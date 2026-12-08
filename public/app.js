'use strict';
/* SoundAI VDR — single-page client. All authorization is enforced server-side;
   this UI only mirrors what the API permits. */

const state = { user: null, route: null, csrf: null, sessionToken: null };

/* ------------------------------- helpers ------------------------------- */
function csrfToken() {
  const m = document.cookie.match(/(?:^|;\s*)vdr_csrf=([^;]+)/);
  return (m ? decodeURIComponent(m[1]) : '') || state.csrf || '';
}
// Always refresh the CSRF token before mutating requests. The token is carried
// only in the X-CSRF-Token header (no cookie), so it works reliably in
// cross-site iframe embedding such as the e2b preview.
async function ensureCsrf() {
  try {
    const r = await fetch('/api/auth/csrf', { credentials: 'same-origin' });
    const d = await r.json();
    if (d && d.csrfToken) state.csrf = d.csrfToken;
  } catch { /* token will be empty; CSRF will be rejected server-side */ }
}
async function api(path, opts = {}, _retried = false) {
  const method = opts.method || 'GET';
  const headers = { ...(opts.headers || {}) };
  if (opts.body && typeof opts.body !== 'string' && !(opts.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  if (!['GET', 'HEAD'].includes(method)) {
    await ensureCsrf();
    headers['X-CSRF-Token'] = csrfToken();
  }
  const res = await fetch(path, { ...opts, method, headers: sessionHeaders(headers), credentials: 'same-origin' });
  let data = null;
  try { data = await res.json(); } catch { /* non-json */ }
  if (res.status === 403 && data && /CSRF/i.test(data.error || '') && !_retried) {
    state.csrf = null; // force refresh from /api/auth/csrf
    return api(path, opts, true);
  }
  if (!res.ok) {
    const err = new Error((data && data.error) || `Request failed (${res.status})`);
    err.status = res.status; err.data = data;
    throw err;
  }
  return data;
}
function sessionHeaders(headers = {}) {
  if (!state.sessionToken) return headers;
  return { ...headers, Authorization: 'Bearer ' + state.sessionToken, 'X-Session-Token': state.sessionToken };
}

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtBytes = (n) => { if (!n && n !== 0) return ''; const u = ['B','KB','MB','GB']; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; };
const fmtDate = (s) => s ? new Date(s).toLocaleString() : '—';
const iconPaths = {
  dashboard: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  folder: 'M3 7V5a1 1 0 0 1 1-1h5l2 3h9a1 1 0 0 1 1 1v11H3z',
  activity: 'M3 12h4l3-6 4 12 3-6h4',
  settings: 'M4 7h16M4 17h16M8 4v6m8 4v6',
  investors: 'M16 21v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2m19 0v-2a4 4 0 0 0-4-4M13 7a3.5 3.5 0 1 0-7 0 3.5 3.5 0 0 0 7 0Zm4-3a3.5 3.5 0 0 1 0 7',
  key: 'M14 10a5 5 0 1 0-4 4l-6 6H2v-3l6-6m10-4h.01',
  audit: 'M6 3h9l3 3v15H6zM9 11h6m-6 4h6',
  shield: 'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11zM9 12l2 2 4-4',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2',
  search: 'M16 10a6 6 0 1 1-12 0 6 6 0 0 1 12 0zm-2 4 5 5',
  chevron: 'm9 5 7 7-7 7',
  download: 'M12 3v12m-4-4 4 4 4-4M4 17v4h16v-4',
  upload: 'M12 16V4m-4 4 4-4 4 4M4 17v4h16v-4',
  plus: 'M12 5v14M5 12h14',
  close: 'm6 6 12 12M18 6 6 18',
};

function icon(name) {
  return `<svg class="ui-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="${iconPaths[name]}"/></svg>`;
}
function iconFor(name) {
  const extension = name.split('.').slice(1).pop();
  return `<span class="ext-chip" aria-hidden="true">${esc(extension?.slice(0, 4) || 'file')}</span>`;
}
function pill(status) { return `<span class="pill ${esc(status)}">${esc(status)}</span>`; }
function levelPill(level) { return `<span class="pill ${esc(level || 'none')}">${esc(level || 'none')}</span>`; }

function alertHtml(type, msg) { return `<div class="alert ${type}" role="${type === 'error' ? 'alert' : 'status'}">${esc(msg)}</div>`; }

/* ------------------------------- router ------------------------------- */
const routes = {};
function route(name, fn) { routes[name] = fn; }

async function render() {
  const hash = location.hash.replace(/^#\/?/, '');
  const [path, query] = hash.split('?');
  const [name, ...rest] = path.split('/');
  const params = new URLSearchParams(query);
  state.route = name || 'dashboard';
  const app = $('#app');

  if (!state.user) {
    // public routes only
    if (state.route === 'accept-invite') return routes['accept-invite'](app, params);
    if (state.route === 'reset-password') return routes['reset-password'](app, params);
    if (state.route === 'forgot-password') return routes['forgot-password'](app);
    return routes.login(app);
  }
  if (state.user.mustChangePassword && !['change-password'].includes(state.route)) {
    return routes['change-password'](app, { forced: true });
  }
  routes[state.route] ? routes[state.route](app, params, rest) : routes.dashboard(app);
}

window.addEventListener('hashchange', render);

function navigate(path) {
  if (location.hash === path) render();
  else location.hash = path;
}

/* ------------------------------- auth views ------------------------------- */
function authShell(title, sub, inner, extra = '') {
  return `
    <main class="auth-wrap">
      <div class="auth-layout">
        <div class="auth-identity">
          <img class="auth-logo" src="/logo-lockup.png" alt="SoundAI" width="749" height="237">
          <div>
            <div class="auth-heading">Virtual Data Room</div>
            <p class="auth-notice">Confidential. Authorized access only. Activity is logged.</p>
            <div class="signal-line" aria-hidden="true"></div>
          </div>
        </div>
        <section class="auth-card" aria-labelledby="auth-title">
          <h1 id="auth-title">${esc(title)}</h1>
          ${sub ? `<p class="hint">${esc(sub)}</p>` : ''}
          <div id="auth-msg"></div>
          ${inner}
          ${extra ? `<div class="auth-extra">${extra}</div>` : ''}
        </section>
      </div>
    </main>`;
}

route('login', (app) => {
  app.innerHTML = authShell('Sign in', 'Use the email address on your invitation.', `
    <form id="login-form">
      <label for="email">Email</label><input id="email" type="email" required autocomplete="username">
      <label for="password">Password</label>
      <div class="password-field">
        <input id="password" type="password" required autocomplete="current-password">
        <button class="password-toggle" type="button" id="password-toggle" aria-controls="password" aria-pressed="false">Show</button>
      </div>
      <button class="btn primary auth-submit" type="submit">Sign in</button>
    </form>`,
    `<a href="#/forgot-password">Forgot password?</a>`);
  $('#password-toggle').addEventListener('click', ({ currentTarget: button }) => {
    const password = $('#password');
    const show = password.type === 'password';
    password.type = show ? 'text' : 'password';
    button.textContent = show ? 'Hide' : 'Show';
    button.setAttribute('aria-pressed', String(show));
  });
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const submit = e.submitter;
    submit.disabled = true;
    submit.textContent = 'Signing in…';
    $('#auth-msg').innerHTML = '';
    try {
      const r = await api('/api/auth/login', { method: 'POST', body: { email: $('#email').value, password: $('#password').value } });
      if (r.twoFactorRequired) {
        state.ticket = r.ticket;
        return routes['two-factor'](app);
      }
      state.user = r.user;
      if (r.sessionToken) state.sessionToken = r.sessionToken;
      navigate('#/dashboard');
    } catch (err) {
      $('#auth-msg').innerHTML = alertHtml('error', err.message);
    } finally {
      submit.disabled = false;
      submit.textContent = 'Sign in';
    }
  });
});

route('two-factor', (app) => {
  app.innerHTML = authShell('Two-factor authentication', 'Enter the 6-digit code from your authenticator app.', `
    <form id="tf-form">
      <label for="code">Authentication code</label><input id="code" inputmode="numeric" pattern="[0-9]*" maxlength="6" required autocomplete="one-time-code">
      <button class="btn primary auth-submit" type="submit">Verify</button>
    </form>`);
  $('#tf-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/auth/login/verify-2fa', { method: 'POST', body: { ticket: state.ticket, code: $('#code').value } });
      state.user = r.user; state.ticket = null;
      if (r.sessionToken) state.sessionToken = r.sessionToken;
      navigate('#/dashboard');
    } catch (err) { $('#auth-msg').innerHTML = alertHtml('error', err.message); }
  });
});

route('forgot-password', (app) => {
  app.innerHTML = authShell('Reset password', 'We will email a reset link if the account exists.', `
    <form id="fp-form">
      <label for="email">Email</label><input id="email" type="email" required>
      <button class="btn primary auth-submit" type="submit">Send reset link</button>
    </form>`,
    `<a href="#/login">Back to sign in</a>`);
  $('#fp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/auth/forgot-password', { method: 'POST', body: { email: $('#email').value } });
      $('#auth-msg').innerHTML = alertHtml('ok', r.message);
    } catch (err) {
      $('#auth-msg').innerHTML = alertHtml('error', err.message);
    }
  });
});

route('reset-password', (app, params) => {
  const token = params.get('token') || '';
  app.innerHTML = authShell('Set a new password', 'Choose a strong password (min 12 chars, upper/lower/digit/symbol).', `
    <form id="rp-form">
      <label for="pw">New password</label><input id="pw" type="password" required autocomplete="new-password">
      <button class="btn primary auth-submit" type="submit">Set password</button>
    </form>`);
  $('#rp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/reset-password', { method: 'POST', body: { token, password: $('#pw').value } });
      $('#auth-msg').innerHTML = alertHtml('ok', 'Password updated. You can now sign in.');
      setTimeout(() => { location.hash = '#/login'; }, 1500);
    } catch (err) { $('#auth-msg').innerHTML = alertHtml('error', err.message); }
  });
});

route('accept-invite', async (app, params) => {
  const token = params.get('token') || '';
  let info = null;
  try { info = await api('/api/auth/invite/' + encodeURIComponent(token)); }
  catch (err) { app.innerHTML = authShell('Invitation', '', `<div class="alert error">${esc(err.message)}</div>`); return; }
  app.innerHTML = authShell('Accept invitation', `Set your password to activate access as ${esc(info.role)}.`, `
    <div class="kv" style="margin-bottom:8px">
      <dt>Email</dt><dd>${esc(info.email)}</dd>
      <dt>Name</dt><dd>${esc(info.fullName)}</dd>
      ${info.organization ? `<dt>Organization</dt><dd>${esc(info.organization)}</dd>` : ''}
    </div>
    <form id="ai-form">
      <label for="pw">Password</label><input id="pw" type="password" required autocomplete="new-password">
      <button class="btn primary auth-submit" type="submit">Activate account</button>
    </form>`);
  $('#ai-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/invite/' + encodeURIComponent(token) + '/accept', { method: 'POST', body: { password: $('#pw').value } });
      $('#auth-msg').innerHTML = alertHtml('ok', 'Account activated. Please sign in.');
      setTimeout(() => { location.hash = '#/login'; }, 1500);
    } catch (err) { $('#auth-msg').innerHTML = alertHtml('error', err.message); }
  });
});

route('change-password', (app, params = {}) => {
  app.innerHTML = authShell('Change password', params.forced ? 'For security, you must set a new password before continuing.' : 'Update your password.', `
    <form id="cp-form">
      <label for="cur">Current password</label><input id="cur" type="password" required autocomplete="current-password">
      <label for="new">New password</label><input id="new" type="password" required autocomplete="new-password">
      <button class="btn primary auth-submit" type="submit">Update password</button>
    </form>`);
  $('#cp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/change-password', { method: 'POST', body: { currentPassword: $('#cur').value, newPassword: $('#new').value } });
      $('#auth-msg').innerHTML = alertHtml('ok', 'Password updated.');
      state.user.mustChangePassword = false;
      setTimeout(() => navigate('#/dashboard'), 800);
    } catch (err) { $('#auth-msg').innerHTML = alertHtml('error', err.message); }
  });
});

/* ------------------------------- app shell ------------------------------- */
const isAdmin = () => ['SUPER_ADMIN', 'ADMIN'].includes(state.user?.role);

function shell(active, content) {
  const roleLabel = { SUPER_ADMIN: 'Super Admin', ADMIN: 'Admin', INVESTOR: 'Investor', VIEWER: 'Viewer' }[state.user.role];
  const navGroup = (label, items) => `<div class="nav-group"><p class="nav-label">${label}</p>${
    items.map(([routeName, name, symbol]) => `<a href="#/${routeName}"${active === routeName ? ' aria-current="page"' : ''}>${icon(symbol)}${name}</a>`).join('')
  }</div>`;
  return `
    <div class="workspace">
      <a class="skip-link" href="#workspace-content">Skip to content</a>
      <aside class="sidebar">
        <a class="workspace-brand" href="#/dashboard" aria-label="SoundAI home"><img src="/logo-lockup-white.png" alt="" width="749" height="237"></a>
        <nav class="nav" aria-label="Main navigation">
          ${navGroup('Workspace', [['dashboard', 'Overview', 'dashboard'], ['data-room', 'Data Room', 'folder'], ['activity', 'Activity', 'activity'], ['settings', 'Settings', 'settings']])}
          ${isAdmin() ? navGroup('Administration', [['investors', 'Investors', 'investors'], ['permissions', 'Permissions', 'key'], ['audit-log', 'Audit log', 'audit'], ['security', 'Security', 'shield']]) : ''}
        </nav>
        <div class="banner">${icon('lock')}<span>Confidential · Access logged</span></div>
      </aside>
      <div class="workspace-main">
        <header class="workspace-header">
          <div class="workspace-title">${icon('shield')}<span>Secure workspace</span></div>
          <div class="account">
            <div class="who"><b>${esc(state.user.fullName)}</b>${esc(roleLabel)}</div>
            <button class="btn-logout" type="button" id="logout-btn">Sign out</button>
          </div>
        </header>
        <main class="wrap" id="workspace-content" tabindex="-1">${content}</main>
      </div>
    </div>`;
}

async function logout() {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
  state.user = null; state.sessionToken = null; navigate('#/login');
}
document.addEventListener('click', (event) => {
  if (event.target.closest('#logout-btn')) logout();
  if (event.target.closest('.skip-link')) {
    event.preventDefault();
    $('#workspace-content').focus();
  }
});

/* ------------------------------- dashboard ------------------------------- */
route('dashboard', async (app) => {
  app.innerHTML = shell('dashboard', '<div class="boot">Loading…</div>');
  try {
    const d = await api('/api/dashboard');
    const isAdm = isAdmin();
    let adminStats = '';
    if (isAdm) {
      const a = await api('/api/admin/dashboard');
      const s = a.stats;
      adminStats = `
      <h2 class="section">Administration overview</h2>
      <div class="grid cols-4">
        ${statCard(s.totalUsers, 'Total users')}
        ${statCard(s.activeInvestors, 'Active investors')}
        ${statCard(s.pendingInvitations, 'Pending invitations')}
        ${statCard(s.suspendedUsers, 'Suspended')}
        ${statCard(s.totalDocuments, 'Documents')}
        ${statCard(s.totalVersions, 'Document versions')}
        ${statCard(s.totalFolders, 'Folders')}
        ${statCard(fmtBytes(s.storageBytes), 'Stored (encrypted)')}
      </div>
      <div class="grid cols-2" style="margin-top:16px">
        <div class="card"><h3>Recent uploads</h3>${activityTable(a.recentUploads)}</div>
        <div class="card"><h3>Recent downloads</h3>${activityTable(a.recentDownloads)}</div>
      </div>
      <div class="grid cols-2" style="margin-top:16px">
        <div class="card"><h3>Security events</h3>${activityTable(a.securityEvents)}</div>
        <div class="card"><h3>Recent sign-ins</h3>${activityTable(a.recentLogins)}</div>
      </div>`;
    }
    const accessNote = d.access.expiresAt
      ? `<div class="alert info">Access window: ${fmtDate(d.access.startsAt)} → <b>${fmtDate(d.access.expiresAt)}</b>${d.access.windowOk ? '' : ' (expired)'}</div>` : '';
    app.innerHTML = shell('dashboard', `
      <div class="page-head"><div><h1>Welcome, ${esc(state.user.fullName.split(' ')[0])}</h1>
      <div class="sub">${esc(state.user.organization || state.user.email)}</div></div>
      <a class="btn primary" href="#/data-room">${icon('folder')} Browse documents</a></div>
      ${accessNote}
      <div class="grid cols-2">
        <div class="card"><h3>Available folders (${d.folders.length})</h3>
          ${d.folders.length ? `<ul class="folder-links">${d.folders.map(f => `<li><a href="#/data-room/${f.id}">${icon('folder')}${esc(f.name)}</a></li>`).join('')}</ul>` : '<div class="empty">No folders are shared with you yet.</div>'}
        </div>
        <div class="card"><h3>Recently added documents</h3>
          ${d.recentDocuments.length ? docRows(d.recentDocuments) : '<div class="empty">No documents available.</div>'}
        </div>
      </div>
      <h2 class="section">Recent activity</h2>
      <div class="card">${activityTable(d.recentActivity)}</div>
      ${adminStats}`);
  } catch (err) { app.innerHTML = shell('dashboard', alertHtml('error', err.message)); }
});

function statCard(v, l) { return `<div class="card"><div class="stat">${esc(String(v))}</div><div class="stat-label">${esc(l)}</div></div>`; }

function activityTable(rows) {
  if (!rows || !rows.length) return '<div class="empty">No activity yet.</div>';
  return `<div class="table-scroll" tabindex="0" role="region" aria-label="Activity records"><table class="data"><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>Result</th></tr></thead><tbody>` +
    rows.map(r => `<tr>
      <td class="mono">${esc(fmtDate(r.ts))}</td>
      <td>${esc(r.user_email || r.email || '—')}</td>
      <td>${esc((r.action || r.type || '').replaceAll('_', ' '))}</td>
      <td>${esc(r.target_name || (r.target_type ? r.target_type + ':' + (r.target_id ?? '') : '—'))}</td>
      <td class="${r.result === 'success' ? 'ok-text' : 'danger-text'}">${esc(r.result)}${r.ip ? ' · ' + esc(r.ip) : ''}</td>
    </tr>`).join('') + '</tbody></table></div>';
}

function docRows(docs) {
  return docs.map(d => `
    <article class="doc-row">
      ${iconFor(d.name)}
      <div class="doc-main">
        <h3 class="doc-name">${esc(d.name)}</h3>
        <div class="doc-meta">${[
          d.current_version ? 'Version ' + d.current_version : '',
          fmtBytes(d.current_size ?? d.size_bytes),
          d.updated_at ? new Date(d.updated_at).toLocaleDateString() : '',
        ].filter(Boolean).map(esc).join(' · ')}</div>
      </div>
      <div class="doc-actions">
        <button class="btn small" type="button" data-preview="${d.id}" aria-label="Preview ${esc(d.name)}">Preview</button>
        ${['download', 'full'].includes(d.effective) ? `<button class="btn small icon-button" type="button" data-download="${d.id}" aria-label="Download ${esc(d.name)}" title="Download">${icon('download')}</button>` : ''}
      </div>
    </article>`).join('');
}

document.addEventListener('click', async (e) => {
  const pv = e.target.closest('[data-preview]');
  const dl = e.target.closest('[data-download]');
  if (pv) return openPreview(+pv.dataset.preview);
  if (dl) return downloadDoc(+dl.dataset.download);
});

async function getFile(url, signal) {
  const response = await fetch(url, { headers: sessionHeaders(), signal });
  if (!response.ok) throw new Error('Could not load the file. Try again.');
  return response;
}

async function downloadDoc(id) {
  try {
    const grant = await api(`/api/documents/${id}/download-url`, { method: 'POST' });
    const response = await getFile(grant.url);
    const name = response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1];
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = name ? decodeURIComponent(name) : 'document';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  } catch (err) { alert(err.message); }
}

/* ------------------------------- data room ------------------------------- */
route('data-room', async (app, params, rest) => {
  const currentHash = location.hash;
  const activeFolder = Number(rest[0]) || null;
  app.innerHTML = shell('data-room', '<div class="boot" role="status">Loading documents…</div>');
  try {
    const scope = new URLSearchParams({ limit: 500 });
    if (activeFolder) scope.set('folderId', activeFolder);
    const [{ folders }, initial] = await Promise.all([api('/api/folders/tree'), api('/api/documents?' + scope)]);
    if (location.hash !== currentHash || !state.user) return;

    const folderById = new Map(folders.map(folder => [folder.id, folder]));
    const folder = folderById.get(activeFolder);
    const children = new Map();
    for (const item of folders) {
      const parent = folderById.has(item.parent_id) ? item.parent_id : null;
      if (!children.has(parent)) children.set(parent, []);
      children.get(parent).push(item);
    }
    const ancestorLinks = [];
    for (let parent = folderById.get(folder?.parent_id); parent && !ancestorLinks.includes(parent); parent = folderById.get(parent.parent_id)) {
      ancestorLinks.unshift(parent);
    }
    const expandedFolders = new Set([activeFolder, ...ancestorLinks.map(item => item.id)]);
    const treeHtml = (parent) => (children.get(parent) || []).map(item => {
      const expanded = expandedFolders.has(item.id);
      return `<li>
        <div class="tree-row">
          <a class="tree-item" href="#/data-room/${item.id}"${item.id === activeFolder ? ' aria-current="page"' : ''}>${icon('folder')}${esc(item.name)}</a>
          ${children.has(item.id) ? `<button class="folder-expander" type="button" aria-label="${esc(item.name)} subfolders" aria-controls="subfolders-${item.id}" aria-expanded="${expanded}">${icon('chevron')}</button>` : ''}
        </div>
        ${children.has(item.id) ? `<ul class="tree-children" id="subfolders-${item.id}"${expanded ? '' : ' hidden'}>${treeHtml(item.id)}</ul>` : ''}
      </li>`;
    }).join('');
    const title = folder?.name || (activeFolder ? 'Folder unavailable' : 'Data Room');

    app.innerHTML = shell('data-room', `
      <div class="page-head">
        <div>
          ${activeFolder ? `<nav class="breadcrumbs" aria-label="Folder location">
            <a href="#/data-room">Data Room</a>
            ${ancestorLinks.map(item => `<span aria-hidden="true">/</span><a href="#/data-room/${item.id}">${esc(item.name)}</a>`).join('')}
          </nav>` : ''}
          <h1>${esc(title)}</h1>
          ${!activeFolder ? '<div class="sub">Browse folders or search your available documents.</div>' : ''}
        </div>
        ${isAdmin() ? `<div class="page-actions">
          <button class="btn" type="button" id="new-folder-btn">${icon('plus')} New folder</button>
          ${folder ? `<button class="btn primary" type="button" id="upload-btn">${icon('upload')} Upload document</button>` : ''}
        </div>` : ''}
      </div>
      <div class="dr">
        <aside class="tree-panel" aria-label="Folders">
          <div class="tree-heading">Folders</div>
          <button class="btn tree-toggle" type="button" aria-controls="folder-tree" aria-expanded="false">Browse folders ${icon('chevron')}</button>
          <nav class="tree" id="folder-tree" aria-label="Folder navigation">
            <a class="tree-item" href="#/data-room"${activeFolder ? '' : ' aria-current="page"'}>${icon('folder')} All documents</a>
            <ul>${treeHtml(null)}</ul>
          </nav>
        </aside>
        <section class="document-panel" aria-label="Documents">
          <div class="toolbar">
            <label class="sr-only" for="search-box">Search documents</label>
            <div class="search-field">${icon('search')}<input type="search" id="search-box" placeholder="${folder ? 'Search this folder' : 'Search documents'}"></div>
            <label class="sr-only" for="tag-filter">Filter by tag</label>
            <select id="tag-filter"><option value="">All tags</option>${initial.tags.map(tag => `<option value="${esc(tag.name)}">${esc(tag.name)} (${esc(tag.count)})</option>`).join('')}</select>
            <button class="btn" type="button" id="clear-filters" hidden>Clear filters</button>
          </div>
          <div class="list-heading"><span>Documents</span><span id="doc-count" role="status"></span></div>
          <div class="doc-list" id="doc-list"></div>
        </section>
      </div>
      <div id="modal-root"></div>`);

    const folderToggle = $('.tree-toggle');
    folderToggle.onclick = () => {
      const open = folderToggle.closest('.tree-panel').classList.toggle('is-open');
      folderToggle.setAttribute('aria-expanded', String(open));
    };

    $('#folder-tree').addEventListener('click', (event) => {
      const button = event.target.closest('.folder-expander');
      if (!button) return;
      const branch = document.getElementById(button.getAttribute('aria-controls'));
      branch.hidden = !branch.hidden;
      button.setAttribute('aria-expanded', String(!branch.hidden));
    });

    const docList = $('#doc-list');
    const count = $('#doc-count');
    const searchBox = $('#search-box');
    const tagFilter = $('#tag-filter');
    const clearFilters = $('#clear-filters');
    let pendingRequest;

    function showResults(documents, filtered) {
      count.textContent = `${documents.length} ${documents.length === 1 ? 'document' : 'documents'}`;
      let empty = 'No documents are available in this view.';
      if (filtered) empty = 'No matching documents. Try a different search or tag.';
      docList.innerHTML = documents.length ? docRows(documents) : `<p class="empty">${empty}</p>`;
    }

    const update = debounce(async () => {
      if (!docList.isConnected) return;
      const q = searchBox.value.trim();
      const tag = tagFilter.value;
      clearFilters.hidden = !(q || tag);
      if (!q && !tag) {
        docList.removeAttribute('aria-busy');
        showResults(initial.documents, false);
        return;
      }

      const request = new AbortController();
      pendingRequest = request;
      const filters = new URLSearchParams(scope);
      if (q) filters.set('q', q);
      if (tag) filters.set('tag', tag);
      docList.setAttribute('aria-busy', 'true');
      try {
        const results = await api('/api/documents?' + filters, { signal: request.signal });
        if (!request.signal.aborted && docList.isConnected) showResults(results.documents, true);
      } catch (error) {
        if (!request.signal.aborted && docList.isConnected) {
          count.textContent = '';
          docList.innerHTML = alertHtml('error', error.message);
        }
      } finally {
        if (pendingRequest === request) docList.removeAttribute('aria-busy');
      }
    }, 220);
    function scheduleFilters() {
      pendingRequest?.abort();
      update();
    }

    showResults(initial.documents, false);
    searchBox.addEventListener('input', scheduleFilters);
    tagFilter.addEventListener('change', scheduleFilters);
    clearFilters.onclick = () => {
      searchBox.value = '';
      tagFilter.value = '';
      scheduleFilters();
      searchBox.focus();
    };
    $('#new-folder-btn')?.addEventListener('click', () => newFolderModal(folder?.id));
    $('#upload-btn')?.addEventListener('click', () => uploadModal(folder.id));
  } catch (err) {
    if (location.hash === currentHash && state.user) app.innerHTML = shell('data-room', alertHtml('error', err.message));
  }
});

function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function modal(html) {
  const root = $('#modal-root');
  root.innerHTML = `<dialog class="modal" aria-labelledby="dialog-title"><div class="modal-content">${html}</div></dialog>`;
  const dialog = $('dialog', root);
  $('h2', dialog).id = 'dialog-title';
  $$('label:not([for])', dialog).forEach((label, index) => {
    const field = label.nextElementSibling;
    if (field?.matches('input, textarea, select')) {
      field.id ||= 'dialog-field-' + index;
      label.htmlFor = field.id;
    }
  });
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog && dialog.getAttribute('aria-busy') !== 'true') dialog.close();
  });
  dialog.addEventListener('cancel', (event) => {
    if (dialog.getAttribute('aria-busy') === 'true') event.preventDefault();
  });
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.showModal();
  return dialog;
}

function newFolderModal(parentId) {
  const m = modal(`<h2>New folder</h2><div id="m-msg"></div>
    <form id="m-form"><label>Name</label><input name="name" required maxlength="200">
    <label>Description</label><textarea name="description" rows="2"></textarea>
    <div class="row"><button type="button" class="btn" id="m-cancel">Cancel</button><button class="btn primary" type="submit">Create</button></div></form>`);
  $('#m-cancel').onclick = () => m.close();
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/folders', { method: 'POST', body: { name: fd.get('name'), description: fd.get('description'), parentId } });
      m.close(); render();
    } catch (err) { $('#m-msg').innerHTML = alertHtml('error', err.message); }
  });
}

function uploadModal(folderId) {
  const m = modal(`<h2>Upload document</h2><div id="m-msg"></div>
    <form id="m-form" enctype="multipart/form-data">
      <label>File (PDF, DOC/DOCX, XLS/XLSX, PPT/PPTX, CSV, TXT, images — max ${'100'} MB)</label>
      <input type="file" name="file" required>
      <label>Name (optional)</label><input name="name" maxlength="300">
      <label>Description</label><textarea name="description" rows="2"></textarea>
      <label>Tags (comma separated)</label><input name="tags" placeholder="confidential, financial">
      <div class="row"><button type="button" class="btn" id="m-cancel">Cancel</button><button class="btn primary" type="submit">Upload securely</button></div>
    </form>`);
  $('#m-cancel').onclick = () => m.close();
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    fd.append('folderId', folderId);
    const submit = e.submitter;
    submit.disabled = true;
    submit.textContent = 'Uploading…';
    try {
      await api('/api/documents/upload', { method: 'POST', body: fd });
      m.close();
      render();
    } catch (err) {
      if (m.open) $('#m-msg', m).innerHTML = alertHtml('error', err.message);
    } finally {
      submit.disabled = false;
      submit.textContent = 'Upload securely';
    }
  });
}

/* ------------------------------- preview ------------------------------- */
let pdfLibrary;

function loadPdfLibrary() {
  pdfLibrary ||= new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = '/vendor/pdfjs/pdf.min.js';
    const fail = () => {
      script.remove();
      reject(new Error('The PDF viewer is unavailable. Try opening the file again.'));
    };
    script.onload = () => window.pdfjsLib ? resolve(window.pdfjsLib) : fail();
    script.onerror = fail;
    document.head.append(script);
  }).catch(error => {
    pdfLibrary = null;
    throw error;
  });
  return pdfLibrary;
}

async function openPreview(docId) {
  if ($('#pv')) return;
  document.body.insertAdjacentHTML('beforeend', `
    <dialog class="preview-overlay" id="pv" aria-labelledby="preview-title">
      <header class="preview-bar">
        <h2 class="title" id="preview-title">Document preview</h2>
        <div class="preview-control">
          <button class="btn small" type="button" id="pv-dl" hidden>${icon('download')} Download</button>
          <button class="btn small" type="button" id="pv-close">${icon('close')} Close</button>
        </div>
      </header>
      <div class="preview-tools" hidden></div>
      <div class="preview-body"><div class="boot" role="status">Loading preview…</div></div>
    </dialog>`);
  const dialog = $('#pv');
  const body = $('.preview-body', dialog);
  const requests = new AbortController();
  let objectUrl;
  let pdfTask;
  $('#pv-close', dialog).onclick = () => dialog.close();
  dialog.addEventListener('close', () => {
    requests.abort();
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    if (pdfTask) void pdfTask.destroy().catch(() => {});
    dialog.remove();
  }, { once: true });
  dialog.showModal();
  try {
    const preview = await api(`/api/documents/${docId}/preview-url`, { method: 'POST', signal: requests.signal });
    if (!dialog.open) return;
    $('#preview-title', dialog).textContent = `${preview.name} · Version ${preview.version}`;
    const download = $('#pv-dl', dialog);
    download.hidden = !preview.canDownload;
    download.onclick = () => downloadDoc(docId);
    const lines = preview.watermarkLines;
    if (preview.mime === 'application/pdf') {
      const pdfjsLib = await loadPdfLibrary();
      if (!dialog.open) return;
      pdfjsLib.GlobalWorkerOptions.workerSrc = '/vendor/pdfjs/pdf.worker.min.js';
      pdfTask = pdfjsLib.getDocument({
        url: preview.url,
        httpHeaders: sessionHeaders(),
        isEvalSupported: false,
      });
      await renderPdf(dialog, await pdfTask.promise, lines);
    } else if (preview.mime.startsWith('image/')) {
      const response = await getFile(preview.url, requests.signal);
      const blob = await response.blob();
      if (!dialog.open) return;
      objectUrl = URL.createObjectURL(blob);
      body.innerHTML = `<div class="pdf-page-wrap"><img class="img-preview" alt="${esc(preview.name)}" src="${esc(objectUrl)}">${wmHtml(lines)}</div>`;
    } else if (['text/plain', 'text/csv'].includes(preview.mime)) {
      const response = await getFile(preview.url, requests.signal);
      const content = await response.text();
      if (!dialog.open) return;
      body.innerHTML = `<div class="text-preview">${esc(content.slice(0, 200000))}${wmHtml(lines)}</div>`;
    } else {
      const note = preview.canDownload ? 'Use Download to open this file.' : 'You have view-only access to this file.';
      body.innerHTML = `<div class="empty"><strong>Preview unavailable for this file type.</strong><br>${note}</div>`;
    }
  } catch (err) {
    if (dialog.open) body.innerHTML = alertHtml('error', err.message);
  }
}

function wmHtml(lines) {
  return lines?.length ? `<div class="wm-layer" aria-hidden="true"><span>${lines.map(esc).join('<br>')}</span></div>` : '';
}

async function renderPdf(dialog, pdf, lines) {
  if (!dialog.open) return;
  const body = $('.preview-body', dialog);
  const tools = $('.preview-tools', dialog);
  tools.innerHTML = `
    <div class="preview-control" aria-label="Page controls">
      <button class="btn small icon-button" type="button" id="pv-prev" aria-label="Previous page">‹</button>
      <span class="mono" id="pv-page" role="status"></span>
      <button class="btn small icon-button" type="button" id="pv-next" aria-label="Next page">›</button>
    </div>
    <div class="preview-control" aria-label="Zoom controls">
      <button class="btn small icon-button" type="button" id="pv-zoom-out" aria-label="Zoom out">−</button>
      <button class="btn small" type="button" id="pv-fit">Fit page</button>
      <button class="btn small icon-button" type="button" id="pv-zoom-in" aria-label="Zoom in">+</button>
    </div>
    <label class="sr-only" for="pv-search">Find in PDF</label>
    <input type="search" id="pv-search" placeholder="Find in PDF">
    <span class="muted" id="pv-search-status" role="status"></span>`;
  tools.hidden = false;
  const prev = $('#pv-prev', dialog);
  const next = $('#pv-next', dialog);
  const searchBox = $('#pv-search', dialog);
  const status = $('#pv-search-status', dialog);
  let pageNumber = 1;
  let zoom = 1;
  let revision = 0;

  async function drawPage(requested) {
    const current = ++revision;
    pageNumber = Math.max(1, Math.min(requested, pdf.numPages));
    prev.disabled = pageNumber === 1;
    next.disabled = pageNumber === pdf.numPages;
    $('#pv-page', dialog).textContent = `${pageNumber} / ${pdf.numPages}`;
    try {
      const page = await pdf.getPage(pageNumber);
      if (!dialog.open || current !== revision) return;
      const initialWidth = page.getViewport({ scale: 1 }).width;
      const fit = Math.min(1, Math.max(1, body.clientWidth - 28) / initialWidth);
      const scale = fit * zoom;
      const pixelRatio = Math.min(window.devicePixelRatio || 1, 2);
      const viewport = page.getViewport({ scale: scale * pixelRatio });
      const canvas = document.createElement('canvas');
      canvas.width = Math.ceil(viewport.width);
      canvas.height = Math.ceil(viewport.height);
      canvas.style.width = viewport.width / pixelRatio + 'px';
      canvas.style.height = viewport.height / pixelRatio + 'px';
      await page.render({ canvasContext: canvas.getContext('2d'), viewport }).promise;
      if (!dialog.open || current !== revision) return;
      const wrap = document.createElement('div');
      wrap.className = 'pdf-page-wrap';
      wrap.append(canvas);
      wrap.insertAdjacentHTML('beforeend', wmHtml(lines));
      body.replaceChildren(wrap);
      body.scrollTo(0, 0);
    } catch (err) {
      if (dialog.open && current === revision) body.innerHTML = alertHtml('error', err.message);
    }
  }
  prev.onclick = () => drawPage(pageNumber - 1);
  next.onclick = () => drawPage(pageNumber + 1);
  $('#pv-fit', dialog).onclick = () => { zoom = 1; drawPage(pageNumber); };
  $('#pv-zoom-out', dialog).onclick = () => { zoom = Math.max(.5, zoom - .25); drawPage(pageNumber); };
  $('#pv-zoom-in', dialog).onclick = () => { zoom = Math.min(3, zoom + .25); drawPage(pageNumber); };
  searchBox.addEventListener('input', debounce(async () => {
    const value = searchBox.value.trim().toLowerCase();
    status.textContent = '';
    if (!value || !dialog.open) return;
    const searching = () => dialog.open && searchBox.value.trim().toLowerCase() === value;
    try {
      for (let number = 1; number <= pdf.numPages && searching(); number++) {
        const page = await pdf.getPage(number);
        const content = await page.getTextContent();
        if (searching() && content.items.map(item => item.str).join(' ').toLowerCase().includes(value)) {
          status.textContent = 'Found on page ' + number;
          drawPage(number);
          return;
        }
      }
      if (searching()) status.textContent = 'No matches';
    } catch (err) {
      if (searching()) status.textContent = 'Search failed.';
    }
  }, 260));
  await drawPage(1);
}

/* ------------------------------- investors ------------------------------- */
route('investors', async (app) => {
  app.innerHTML = shell('investors', '<div class="boot">Loading…</div>');
  try {
    const { users } = await api('/api/users');
    app.innerHTML = shell('investors', `
      <div class="page-head"><div><h1>Investors & Users</h1><div class="sub">${users.length} account(s) · deny-by-default access</div></div>
      <button class="btn primary" id="invite-btn">+ Invite investor</button></div>
      <div class="card table-scroll" tabindex="0" role="region" aria-label="Investor accounts"><table class="data">
        <thead><tr><th>Name</th><th>Email</th><th>Organization</th><th>Role</th><th>Status</th><th>Invited</th><th>Last login</th><th>Access window</th><th></th></tr></thead>
        <tbody>${users.map(u => `<tr>
          <td><b>${esc(u.fullName)}</b></td><td>${esc(u.email)}</td><td>${esc(u.organization || '—')}</td>
          <td>${esc(u.role)}</td><td>${pill(u.status)}</td>
          <td class="mono">${esc(fmtDate(u.invitedAt))}</td><td class="mono">${esc(fmtDate(u.lastLoginAt))}</td>
          <td class="mono">${u.accessExpiresAt ? esc(fmtDate(u.accessStartsAt)) + ' → ' + esc(fmtDate(u.accessExpiresAt)) : '—'}</td>
          <td style="white-space:nowrap">
            <button class="btn small" data-perms="${u.id}">Permissions</button>
            ${u.status === 'invited' ? `<button class="btn small" data-resend="${u.id}">Resend</button>` : ''}
            ${u.status === 'suspended' ? `<button class="btn small" data-reactivate="${u.id}">Reactivate</button>` : `<button class="btn small danger" data-suspend="${u.id}">Suspend</button>`}
            ${!u.passwordManaged ? `<button class="btn small" data-reset="${u.id}">Reset access</button>` : ''}
            <button class="btn small" data-edit="${u.id}">Edit</button>
            <button class="btn small danger" data-remove="${u.id}">Remove</button>
          </td></tr>`).join('')}
        </tbody></table></div>
      <div id="modal-root"></div>`);
    $('#invite-btn').onclick = () => inviteModal();
    $$('[data-perms]').forEach(b => b.onclick = () => permsModal(+b.dataset.perms));
    $$('[data-resend]').forEach(b => b.onclick = async () => { try { await api(`/api/users/${b.dataset.resend}/resend-invitation`, { method: 'POST' }); render(); } catch (e) { alert(e.message); } });
    $$('[data-suspend]').forEach(b => b.onclick = async () => { if (confirm('Suspend this user? All sessions are revoked.')) { try { await api(`/api/users/${b.dataset.suspend}/suspend`, { method: 'POST' }); render(); } catch (e) { alert(e.message); } } });
    $$('[data-reactivate]').forEach(b => b.onclick = async () => { try { await api(`/api/users/${b.dataset.reactivate}/reactivate`, { method: 'POST' }); render(); } catch (e) { alert(e.message); } });
    $$('[data-reset]').forEach(b => b.onclick = async () => { if (confirm('Revoke all sessions and force a password reset on next login?')) { try { await api(`/api/users/${b.dataset.reset}/reset-access`, { method: 'POST' }); render(); } catch (e) { alert(e.message); } } });
    $$('[data-remove]').forEach(b => b.onclick = async () => { if (confirm('Permanently remove this user and all their permissions?')) { try { await api(`/api/users/${b.dataset.remove}`, { method: 'DELETE' }); render(); } catch (e) { alert(e.message); } } });
    $$('[data-edit]').forEach(b => b.onclick = () => editUserModal(+b.dataset.edit));
  } catch (err) { app.innerHTML = shell('investors', alertHtml('error', err.message)); }
});

function inviteModal() {
  const dialog = modal(`<h2>Invite investor</h2><div id="m-msg"></div>
    <form id="m-form" autocomplete="off">
      <label>Full name</label><input name="fullName" required maxlength="200">
      <label>Email</label><input name="email" type="email" required>
      <label>Organization</label><input name="organization" maxlength="200">
      <label>Role</label><select name="role"><option>INVESTOR</option><option>VIEWER</option><option>ADMIN</option></select>
      <label>Access method</label>
      <select id="invite-method">
        <option value="link">Email invitation link</option>
        <option value="password">Temporary password to share</option>
      </select>
      <div id="invite-password" hidden>
        <label for="temporary-password">Temporary password</label>
        <div class="credential-field">
          <input id="temporary-password" name="temporaryPassword" readonly disabled autocomplete="off" spellcheck="false">
          <button type="button" class="btn" id="generate-password">Generate new</button>
        </div>
        <p class="muted">Share the credentials directly with the recipient. They’ll set a new password on first sign-in.</p>
      </div>
      <div class="row"><button type="button" class="btn" id="m-cancel">Cancel</button><button class="btn primary" type="submit">Send invitation</button></div>
    </form>`);
  const form = $('#m-form', dialog);
  const method = $('#invite-method', dialog);
  const field = $('#temporary-password', dialog);
  const submit = $('button[type="submit"]', form);
  const cancel = $('#m-cancel', dialog);
  const generate = () => {
    const bytes = crypto.getRandomValues(new Uint8Array(20));
    field.value = 'Vd1!' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  };
  cancel.onclick = () => dialog.close();
  $('#generate-password', dialog).onclick = generate;
  method.onchange = () => {
    const manual = method.value === 'password';
    $('#invite-password', dialog).hidden = !manual;
    field.disabled = !manual;
    if (manual) generate();
    else field.value = '';
    submit.textContent = manual ? 'Create account' : 'Send invitation';
  };
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(form));
    const label = submit.textContent;
    submit.disabled = true;
    cancel.disabled = true;
    dialog.setAttribute('aria-busy', 'true');
    submit.textContent = 'Saving…';
    $('#m-msg', dialog).innerHTML = '';
    try {
      await api('/api/users/invite', { method: 'POST', body });
      if (!dialog.open) return;
      if (body.temporaryPassword) showInvitationCredentials(dialog, body);
      else {
        dialog.close();
        render();
      }
    } catch (error) {
      if (dialog.open) $('#m-msg', dialog).innerHTML = alertHtml('error', error.message);
    } finally {
      dialog.removeAttribute('aria-busy');
      cancel.disabled = false;
      submit.disabled = false;
      submit.textContent = label;
    }
  });
}

function showInvitationCredentials(dialog, { email, temporaryPassword }) {
  const content = $('.modal-content', dialog);
  content.innerHTML = `<h2 id="dialog-title" tabindex="-1">Account created</h2>
    <p class="muted">Copy and share these credentials with the recipient. The password is shown here once.</p>
    <label for="invitation-credentials">Sign-in details</label>
    <textarea id="invitation-credentials" rows="4" readonly autocomplete="off" spellcheck="false"></textarea>
    <p id="copy-status" role="status"></p>
    <div class="row"><button type="button" class="btn" id="copy-credentials">Copy credentials</button>
    <button type="button" class="btn primary" id="m-close">Done</button></div>`;
  const credentials = $('#invitation-credentials', dialog);
  credentials.value = ['Sign in: ' + new URL('/#/login', location.origin).href, 'Email: ' + email, 'Temporary password: ' + temporaryPassword].join('\n');
  $('#copy-credentials', dialog).onclick = async () => {
    const status = $('#copy-status', dialog);
    try {
      await navigator.clipboard.writeText(credentials.value);
      status.textContent = 'Copied.';
    } catch {
      credentials.select();
      status.textContent = 'Copy the selected credentials.';
    }
  };
  $('#m-close', dialog).onclick = () => dialog.close();
  dialog.addEventListener('close', () => { if (state.route === 'investors') render(); }, { once: true });
  $('#dialog-title', dialog).focus();
}

async function editUserModal(id) {
  const { user } = await api('/api/users/' + id);
  const dt = (s) => s ? new Date(s).toISOString().slice(0, 16) : '';
  const m = modal(`<h2>Edit ${esc(user.fullName)}</h2><div id="m-msg"></div>
    <form id="m-form">
      <label>Full name</label><input name="fullName" value="${esc(user.fullName)}" required>
      <label>Organization</label><input name="organization" value="${esc(user.organization || '')}">
      <label>Role</label><select name="role">${['INVESTOR','VIEWER','ADMIN','SUPER_ADMIN'].map(r => `<option ${r === user.role ? 'selected' : ''}>${r}</option>`).join('')}</select>
      <label>Access start (optional)</label><input name="accessStartsAt" type="datetime-local" value="${dt(user.accessStartsAt)}">
      <label>Access expiration (optional)</label><input name="accessExpiresAt" type="datetime-local" value="${dt(user.accessExpiresAt)}">
      <div class="row"><button type="button" class="btn" id="m-cancel">Cancel</button><button class="btn primary" type="submit">Save</button></div>
    </form>`);
  $('#m-cancel').onclick = () => m.close();
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = {
      fullName: fd.get('fullName'), organization: fd.get('organization'), role: fd.get('role'),
      accessStartsAt: fd.get('accessStartsAt') || null, accessExpiresAt: fd.get('accessExpiresAt') || null,
    };
    try { await api('/api/users/' + id, { method: 'PATCH', body }); m.close(); render(); }
    catch (err) { $('#m-msg').innerHTML = alertHtml('error', err.message); }
  });
}

async function permsModal(userId) {
  const [{ user }, { permissions }, { folders }] = await Promise.all([
    api('/api/users/' + userId), api('/api/permissions/user/' + userId), api('/api/folders/tree')]);
  const m = modal(`<h2>Permissions — ${esc(user.fullName)}</h2>
    <p class="muted">Deny by default. Grant access per folder or per document. Document grants override folder grants.</p>
    <div id="m-msg"></div>
    <h3 style="margin:10px 0 6px">Grant folder access</h3>
    <form id="grant-folder" style="display:flex;gap:8px;align-items:end">
      <div style="flex:1"><label>Folder</label><select name="folderId">${folders.map(f => `<option value="${f.id}">${esc(f.path || f.name)}</option>`).join('')}</select></div>
      <div><label>Level</label><select name="level"><option value="view">view</option><option value="download">view+download</option><option value="full">full</option></select></div>
      <button class="btn primary" type="submit">Grant</button>
    </form>
    <h3 style="margin:16px 0 6px">Current grants</h3>
    <div id="perm-list">${permissions.length ? `<table class="data"><thead><tr><th>Scope</th><th>Target</th><th>Level</th><th></th></tr></thead><tbody>
      ${permissions.map(p => `<tr><td>${p.folder_id ? 'folder' : 'document'}</td><td>${esc(p.folder_name || p.document_name || '#' + (p.folder_id || p.document_id))}</td><td>${levelPill(p.level)}</td>
      <td><button class="btn small danger" data-revoke="${p.id}">Revoke</button></td></tr>`).join('')}</tbody></table>` : '<div class="empty">No explicit grants — access is denied everywhere.</div>'}</div>
    <div class="row"><button class="btn" id="m-close">Close</button></div>`);
  $('#m-close').onclick = () => m.close();
  $('#grant-folder').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/permissions', { method: 'POST', body: { userId, folderId: +fd.get('folderId'), level: fd.get('level') } });
      permsModal(userId);
    } catch (err) { $('#m-msg').innerHTML = alertHtml('error', err.message); }
  });
  $$('[data-revoke]').forEach(b => b.onclick = async () => {
    try { await api('/api/permissions/' + b.dataset.revoke, { method: 'DELETE' }); permsModal(userId); }
    catch (err) { $('#m-msg').innerHTML = alertHtml('error', err.message); }
  });
}

/* ------------------------------- permissions matrix ------------------------------- */
route('permissions', async (app) => {
  app.innerHTML = shell('permissions', '<div class="boot">Loading…</div>');
  try {
    const m = await api('/api/permissions/matrix');
    const permMap = {};
    for (const p of m.permissions) permMap[`${p.user_id}:${p.folder_id || 0}:${p.document_id || 0}`] = p.level;
    app.innerHTML = shell('permissions', `
      <div class="page-head"><div><h1>Access permissions</h1><div class="sub">Folder-level grants · ${m.users.length} investors/viewers · ${m.folders.length} folders</div></div></div>
      <div class="card" style="overflow:auto"><table class="data">
        <thead><tr><th>Investor</th>${m.folders.map(f => `<th style="writing-mode:vertical-rl;max-width:40px" title="${esc(f.path)}">${esc(f.name)}</th>`).join('')}</tr></thead>
        <tbody>${m.users.map(u => `<tr><td><b>${esc(u.fullName)}</b><br><span class="muted">${esc(u.email)}</span><br>${pill(u.status)}</td>
          ${m.folders.map(f => { const l = permMap[`${u.id}:${f.id}:0`] || 'none'; return `<td style="text-align:center"><span class="pill ${l}">${l === 'none' ? '—' : l[0].toUpperCase()}</span></td>`; }).join('')}
        </tr>`).join('')}</tbody></table></div>
      <p class="muted" style="margin-top:10px">V = view only · D = view + download · F = full · — = no access (default). Click “Permissions” on the Investors page to manage grants.</p>`);
  } catch (err) { app.innerHTML = shell('permissions', alertHtml('error', err.message)); }
});

/* ------------------------------- activity / audit ------------------------------- */
route('activity', async (app) => {
  app.innerHTML = shell('activity', '<div class="boot">Loading…</div>');
  try {
    const isAdm = isAdmin();
    const { logs, total } = await api('/api/audit?limit=200');
    app.innerHTML = shell('activity', `
      <div class="page-head"><div><h1>Activity</h1><div class="sub">${isAdm ? 'Complete audit trail' : 'Your activity'} · ${total} event(s)</div></div>
      <div class="card">${activityTable(logs)}</div>`);
  } catch (err) { app.innerHTML = shell('activity', alertHtml('error', err.message)); }
});

route('audit-log', async (app) => {
  app.innerHTML = shell('audit-log', '<div class="boot">Loading…</div>');
  try {
    const [{ logs, total }, { events, counts }] = await Promise.all([
      api('/api/audit?limit=300'), api('/api/audit/security-events?limit=100')]);
    app.innerHTML = shell('audit-log', `
      <div class="page-head"><div><h1>Audit log</h1><div class="sub">${total} events · tamper-evident append-only trail</div></div>
      <div class="grid cols-2">
        <div class="card"><h3>Security events</h3>
          ${counts.length ? `<p>${counts.map(c => `<span class="tag">${esc(c.type)}: ${c.c}</span>`).join('')}</p>` : ''}
          ${activityTable(events)}</div>
        <div class="card"><h3>Full audit trail</h3>${activityTable(logs)}</div>
      </div>`);
  } catch (err) { app.innerHTML = shell('audit-log', alertHtml('error', err.message)); }
});

route('security', async (app) => {
  app.innerHTML = shell('security', '<div class="boot">Loading…</div>');
  try {
    const [s, sec, { events }] = await Promise.all([
      api('/api/admin/settings'), api('/api/admin/security'), api('/api/audit/security-events?limit=50')]);
    const sk = s.security;
    app.innerHTML = shell('security', `
      <div class="page-head"><div><h1>Security</h1><div class="sub">Session policy, brute-force protection, lockouts</div></div>
      <div class="grid cols-2">
        <div class="card"><h3>Session & lockout policy</h3><dl class="kv">
          <dt>Idle session timeout</dt><dd>${sk.sessionIdleTimeoutMinutes} min</dd>
          <dt>Absolute session limit</dt><dd>${sk.sessionAbsoluteTimeoutHours} h</dd>
          <dt>Login attempts before lockout</dt><dd>${sk.loginMaxAttempts} per ${sk.loginWindowMinutes ? '' : ''}window</dd>
          <dt>Lockout duration</dt><dd>${sk.loginLockoutMinutes} min</dd>
          <dt>Max upload size</dt><dd>${fmtBytes(sk.maxUploadBytes)}</dd>
          <dt>Password min length</dt><dd>${sk.passwordMinLength}</dd>
          <dt>Reset token TTL</dt><dd>${sk.resetTokenTtlMinutes} min</dd>
          <dt>Malware scanner</dt><dd>${sk.avScanConfigured ? 'configured (AV_SCAN_COMMAND)' : 'not configured — set AV_SCAN_COMMAND'}</dd>
          <dt>HTTPS enforced</dt><dd>${sk.httpsEnforced ? 'yes' : 'NO — configure TLS before production'}</dd>
        </dl></div>
        <div class="card"><h3>Active lockouts</h3>
          ${sec.lockouts.length ? `<table class="data"><thead><tr><th>Key</th><th>Attempts</th><th>Locked until</th></tr></thead><tbody>${sec.lockouts.map(l => `<tr><td class="mono">${esc(l.key)}</td><td>${l.attempts}</td><td class="mono">${esc(fmtDate(l.locked_until))}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No active lockouts.</div>'}</div>
      </div>
      <h2 class="section">Recent security events</h2>
      <div class="card">${activityTable(events)}</div>`);
  } catch (err) { app.innerHTML = shell('security', alertHtml('error', err.message)); }
});

/* ------------------------------- settings ------------------------------- */
route('settings', async (app) => {
  app.innerHTML = shell('settings', '<div class="boot">Loading…</div>');
  try {
    const isAdm = isAdmin();
    const wm = isAdm ? (await api('/api/admin/settings')).watermark : null;
    app.innerHTML = shell('settings', `
      <div class="page-head"><div><h1>Settings</h1><div class="sub">Account security & data-room configuration</div></div>
      <div class="grid cols-2">
        <div class="card"><h3>My account</h3><dl class="kv">
          <dt>Name</dt><dd>${esc(state.user.fullName)}</dd><dt>Email</dt><dd>${esc(state.user.email)}</dd>
          <dt>Role</dt><dd>${esc(state.user.role)}</dd><dt>2FA</dt><dd>${state.user.totpEnabled ? 'enabled' : 'not enabled'} ${state.user.totpEnabled ? `<button class="btn small danger" id="two-factor-disable">Disable</button>` : `<button class="btn small" id="two-factor-setup">Set up 2FA</button>`}</dd>
        </dl>
        ${state.user.passwordManaged ? '<p class="muted">The deployment settings manage this password.</p>' : '<div style="margin-top:12px"><a class="btn" href="#/change-password">Change password</a></div>'}
        <div id="two-factor-box"></div></div>
        ${isAdm ? `<div class="card"><h3>Document watermarking</h3><div id="wm-msg"></div>
        <form id="wm-form">
          <label><input type="checkbox" name="enabled" ${wm.enabled ? 'checked' : ''} style="width:auto"> Enable watermark on previews & PDF downloads</label>
          <label>Watermark text</label><input name="text" value="${esc(wm.text)}" maxlength="200">
          <label><input type="checkbox" name="includeInvestor" ${wm.includeInvestor ? 'checked' : ''} style="width:auto"> Include investor name</label>
          <label><input type="checkbox" name="includeEmail" ${wm.includeEmail ? 'checked' : ''} style="width:auto"> Include investor email</label>
          <label><input type="checkbox" name="includeTimestamp" ${wm.includeTimestamp ? 'checked' : ''} style="width:auto"> Include timestamp</label>
          <label>Opacity (0.05–0.9)</label><input name="opacity" type="number" step="0.01" min="0.05" max="0.9" value="${wm.opacity}">
          <div style="margin-top:12px"><button class="btn primary" type="submit">Save watermark settings</button>
          <button class="btn" type="button" id="wm-test">Preview lines</button></div>
        </form></div>` : ''}
      </div>
      ${isAdm ? `<h2 class="section">Access analytics (last 30 days)</h2><div id="analytics"></div>` : ''}`);
    const su = $('#two-factor-setup');
    if (su) su.onclick = async () => {
      const r = await api('/api/auth/2fa/setup', { method: 'POST' });
      $('#two-factor-box').innerHTML = `<div class="alert info">Scan this QR or enter the secret in your authenticator app, then confirm with a code.
        ${r.qr ? `<div style="text-align:center;margin:8px"><img src="${r.qr}" width="160"></div>` : ''}
        <div class="mono" style="word-break:break-all">${esc(r.secret)}</div>
        <form id="two-factor-confirm" style="margin-top:8px"><label>6-digit code</label><input name="code" inputmode="numeric" maxlength="6" required>
        <button class="btn primary" style="margin-top:8px">Confirm & enable 2FA</button></form></div>`;
      $('#two-factor-confirm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try { await api('/api/auth/2fa/confirm', { method: 'POST', body: { code: new FormData(e.target).get('code') } }); location.hash = '#/settings'; render(); }
        catch (err) { alert(err.message); }
      });
    };
    const dis = $('#two-factor-disable');
    if (dis) dis.onclick = async () => {
      const pw = prompt('Enter your current password to disable 2FA:');
      if (!pw) return;
      try { await api('/api/auth/2fa/disable', { method: 'POST', body: { password: pw } }); render(); }
      catch (err) { alert(err.message); }
    };
    const wf = $('#wm-form');
    if (wf) wf.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/admin/settings/watermark', { method: 'PUT', body: {
          enabled: fd.get('enabled') === 'on', text: fd.get('text'),
          includeInvestor: fd.get('includeInvestor') === 'on', includeEmail: fd.get('includeEmail') === 'on',
          includeTimestamp: fd.get('includeTimestamp') === 'on', opacity: +fd.get('opacity') } });
        $('#wm-msg').innerHTML = alertHtml('ok', 'Watermark settings saved.');
      } catch (err) { $('#wm-msg').innerHTML = alertHtml('error', err.message); }
    });
    const wt = $('#wm-test');
    if (wt) wt.onclick = async () => {
      const r = await api('/api/admin/settings/test-watermark', { method: 'POST' });
      $('#wm-msg').innerHTML = alertHtml('info', 'Stamped lines: ' + r.lines.join(' | '));
    };
    if (isAdm) {
      const an = await api('/api/audit/analytics');
      $('#analytics').innerHTML = `
        <div class="grid cols-3">
          <div class="card"><h3>Investor activity</h3><table class="data"><thead><tr><th>Investor</th><th>Previews</th><th>Downloads</th><th>Last activity</th></tr></thead>
          <tbody>${an.perInvestor.map(p => `<tr><td>${esc(p.full_name)}<br><span class="muted">${esc(p.email)}</span></td><td>${p.previews || 0}</td><td>${p.downloads || 0}</td><td class="mono">${esc(fmtDate(p.last_activity))}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No investors yet</td></tr>'}</tbody></table></div>
          <div class="card"><h3>Most accessed documents</h3><table class="data"><thead><tr><th>Document</th><th>Views</th><th>Downloads</th></tr></thead>
          <tbody>${an.topDocs.map(t => `<tr><td>${esc(t.target_name)}</td><td>${t.views}</td><td>${t.downloads}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">No activity</td></tr>'}</tbody></table></div>
          <div class="card"><h3>Folder activity</h3><table class="data"><thead><tr><th>Folder</th><th>Views</th><th>Downloads</th></tr></thead>
          <tbody>${an.folderActivity.map(f => `<tr><td>${esc(f.folder_name)}</td><td>${f.previews}</td><td>${f.downloads}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">No activity</td></tr>'}</tbody></table></div>
        </div>`;
    }
  } catch (err) { app.innerHTML = shell('settings', alertHtml('error', err.message)); }
});

/* ------------------------------- boot ------------------------------- */
(async function boot() {
  try {
    const r = await api('/api/auth/me');
    state.user = r.user;
  } catch (error) {
    state.user = null;
    if (!error.status || error.status >= 500) {
      $('#app').innerHTML = authShell('Data room unavailable', 'Try again in a moment.',
        '<button type="button" class="btn primary auth-submit" id="retry-startup">Retry</button>');
      $('#retry-startup').onclick = () => location.reload();
      return;
    }
  }
  if (!location.hash) navigate('#/dashboard');
  else render();
})();
