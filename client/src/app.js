'use strict';
/* SoundAI VDR — single-page client. All authorization is enforced server-side;
   this UI only mirrors what the API permits. */
import logoLockup from './assets/logo-lockup.svg';
import logoIcon from './assets/logo-icon.svg';

const state = { user: null, route: null, data: {}, csrf: null, sessionToken: null };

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
  if (state.sessionToken) {
    headers['Authorization'] = 'Bearer ' + state.sessionToken;
    headers['X-Session-Token'] = state.sessionToken;
  }
  const res = await fetch(path, { ...opts, method, headers, credentials: 'same-origin' });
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
const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtBytes = (n) => { if (!n && n !== 0) return ''; const u = ['B','KB','MB','GB']; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; };
const fmtDate = (s) => s ? new Date(s).toLocaleString() : '—';
const FOLDER_SVG = '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M1.5 4.5a1 1 0 0 1 1-1h3l1.5 1.8h6.5a1 1 0 0 1 1 1v6.2a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1v-8z"/></svg>';
function iconFor(name, mime) {
  const ext = (name.split('.').pop() || 'file').toLowerCase().slice(0, 4);
  return `<span class="ext-chip">${esc(ext)}</span>`;
}
function pill(status) { return `<span class="pill ${esc(status)}">${esc(status)}</span>`; }
function levelPill(level) { return `<span class="pill ${esc(level || 'none')}">${esc(level || 'none')}</span>`; }

function alertHtml(type, msg) { return `<div class="alert ${type}">${esc(msg)}</div>`; }

/* ------------------------------- router ------------------------------- */
const routes = {};
function route(name, fn) { routes[name] = fn; }

async function render() {
  const hash = location.hash.replace(/^#\/?/, '');
  const [name, ...rest] = hash.split('/');
  const params = new URLSearchParams(rest.join('?').split('?')[1] || '');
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

/* ------------------------------- auth views ------------------------------- */
function authShell(title, sub, inner, extra = '') {
  return `
  <div class="auth-wrap"><div class="auth-card">
    <div class="brand-lg"><img src="${logoLockup}" alt="SoundAI"></div>
    <div class="brand-sub">Secure Virtual Data Room</div>
    <h2>${esc(title)}</h2>
    <div class="hint">${esc(sub)}</div>
    <div id="auth-msg"></div>
    ${inner}
    ${extra}
  </div></div>`;
}

route('login', (app) => {
  app.innerHTML = authShell('Sign in', 'Confidential — authorized access only. All activity is logged.', `
    <form id="login-form">
      <label for="email">Email</label><input id="email" type="email" required autocomplete="username">
      <label for="password">Password</label><input id="password" type="password" required autocomplete="current-password">
      <div style="margin-top:16px"><button class="btn primary" style="width:100%" type="submit">Sign in</button></div>
    </form>`,
    `<div style="margin-top:14px;text-align:center"><a href="#/forgot-password">Forgot password?</a></div>`);
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#auth-msg').innerHTML = '';
    try {
      const r = await api('/api/auth/login', { method: 'POST', body: { email: $('#email').value, password: $('#password').value } });
      if (r.twoFactorRequired) {
        state.ticket = r.ticket;
        return routes['two-factor'](app);
      }
      state.user = r.user;
      if (r.sessionToken) state.sessionToken = r.sessionToken;
      location.hash = '#/dashboard';
      render();
    } catch (err) {
      $('#auth-msg').innerHTML = alertHtml('error', err.message);
    }
  });
});

route('two-factor', (app) => {
  app.innerHTML = authShell('Two-factor authentication', 'Enter the 6-digit code from your authenticator app.', `
    <form id="tf-form">
      <label for="code">Authentication code</label><input id="code" inputmode="numeric" pattern="[0-9]*" maxlength="6" required autocomplete="one-time-code">
      <div style="margin-top:16px"><button class="btn primary" style="width:100%" type="submit">Verify</button></div>
    </form>`);
  $('#tf-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/auth/login/verify-2fa', { method: 'POST', body: { ticket: state.ticket, code: $('#code').value } });
      state.user = r.user; state.ticket = null;
      if (r.sessionToken) state.sessionToken = r.sessionToken;
      location.hash = '#/dashboard'; render();
    } catch (err) { $('#auth-msg').innerHTML = alertHtml('error', err.message); }
  });
});

route('forgot-password', (app) => {
  app.innerHTML = authShell('Reset password', 'We will email a reset link if the account exists.', `
    <form id="fp-form">
      <label for="email">Email</label><input id="email" type="email" required>
      <div style="margin-top:16px"><button class="btn primary" style="width:100%" type="submit">Send reset link</button></div>
    </form>`,
    `<div style="margin-top:14px;text-align:center"><a href="#/login">Back to sign in</a></div>`);
  $('#fp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const r = await api('/api/auth/forgot-password', { method: 'POST', body: { email: $('#email').value } });
    $('#auth-msg').innerHTML = alertHtml('ok', r.message);
  });
});

route('reset-password', (app, params) => {
  const token = params.get('token') || '';
  app.innerHTML = authShell('Set a new password', 'Choose a strong password (min 12 chars, upper/lower/digit/symbol).', `
    <form id="rp-form">
      <label for="pw">New password</label><input id="pw" type="password" required autocomplete="new-password">
      <div style="margin-top:16px"><button class="btn primary" style="width:100%" type="submit">Set password</button></div>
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
      <div style="margin-top:16px"><button class="btn primary" style="width:100%" type="submit">Activate account</button></div>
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
    <div id="auth-msg"></div>
    <form id="cp-form">
      <label for="cur">Current password</label><input id="cur" type="password" required autocomplete="current-password">
      <label for="new">New password</label><input id="new" type="password" required autocomplete="new-password">
      <div style="margin-top:16px"><button class="btn primary" style="width:100%" type="submit">Update password</button></div>
    </form>`);
  $('#cp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/change-password', { method: 'POST', body: { currentPassword: $('#cur').value, newPassword: $('#new').value } });
      $('#auth-msg').innerHTML = alertHtml('ok', 'Password updated.');
      state.user.mustChangePassword = false;
      setTimeout(() => { location.hash = '#/dashboard'; render(); }, 800);
    } catch (err) { $('#auth-msg').innerHTML = alertHtml('error', err.message); }
  });
});

/* ------------------------------- app shell ------------------------------- */
function navItems() {
  const items = [['dashboard', 'Dashboard'], ['data-room', 'Data Room'], ['activity', 'Activity'], ['settings', 'Settings']];
  if (['SUPER_ADMIN', 'ADMIN'].includes(state.user.role)) {
    items.splice(2, 0, ['investors', 'Investors'], ['permissions', 'Permissions']);
    items.push(['audit-log', 'Audit Log'], ['security', 'Security']);
  }
  return items;
}

function shell(active, content) {
  const roleLabel = { SUPER_ADMIN: 'Super Admin', ADMIN: 'Admin', INVESTOR: 'Investor', VIEWER: 'Viewer' }[state.user.role];
  return `
  <div class="topbar">
    <div class="brand"><img src="${logoIcon}" alt=""><span><span class="wm">SoundAI</span><small>Virtual Data Room</small></span></div>
    <nav class="nav">${navItems().map(([r, l]) => `<a href="#/${r}" class="${active === r ? 'active' : ''}">${l}</a>`).join('')}</nav>
    <div class="who"><b>${esc(state.user.fullName)}</b>${roleLabel} · ${esc(state.user.email)}</div>
    <button class="btn-logout" id="logout-btn">Sign out</button>
  </div>
  <div class="banner">Confidential — Sound AI · Authorized access only · All activity is monitored and logged</div>
  <div class="wrap">${content}</div>`;
}

async function logout() {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
  state.user = null; state.sessionToken = null; location.hash = '#/login'; render();
}
document.addEventListener('click', (e) => { if (e.target && e.target.id === 'logout-btn') logout(); });

/* ------------------------------- dashboard ------------------------------- */
route('dashboard', async (app) => {
  app.innerHTML = shell('dashboard', '<div class="boot">Loading…</div>');
  try {
    const d = await api('/api/dashboard');
    const isAdm = ['SUPER_ADMIN', 'ADMIN'].includes(state.user.role);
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
        <div class="card"><h3>Security events</h3>${activityTable(a.securityEvents, true)}</div>
        <div class="card"><h3>Recent sign-ins</h3>${activityTable(a.recentLogins)}</div>
      </div>`;
    }
    const accessNote = d.access.expiresAt
      ? `<div class="alert info">Access window: ${fmtDate(d.access.startsAt)} → <b>${fmtDate(d.access.expiresAt)}</b>${d.access.windowOk ? '' : ' (expired)'}</div>` : '';
    app.innerHTML = shell('dashboard', `
      <div class="page-head"><div><h1>Welcome, ${esc(state.user.fullName.split(' ')[0])}</h1>
      <div class="sub">${esc(state.user.organization || state.user.email)} · ${new Date().toLocaleDateString(undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })}</div></div></div>
      ${accessNote}
      <div class="grid cols-2">
        <div class="card"><h3>Available folders (${d.folders.length})</h3>
          ${d.folders.length ? `<div style="max-height:280px;overflow:auto">${d.folders.map(f => `<div style="padding:4px 0"><a href="#/data-room/${f.id}">${esc(f.path || f.name)}</a></div>`).join('')}</div>` : '<div class="empty">No folders are shared with you yet.</div>'}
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

function activityTable(rows, sec = false) {
  if (!rows || !rows.length) return '<div class="empty">No activity yet.</div>';
  return `<table class="data"><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>Result</th></tr></thead><tbody>` +
    rows.map(r => `<tr>
      <td class="mono">${esc(fmtDate(r.ts))}</td>
      <td>${esc(r.user_email || r.email || '—')}</td>
      <td>${esc(r.action)}</td>
      <td>${esc(r.target_name || (r.target_type ? r.target_type + ':' + (r.target_id ?? '') : '—'))}</td>
      <td class="${r.result === 'success' ? 'ok-text' : 'danger-text'}">${esc(r.result)}${r.ip ? ' · ' + esc(r.ip) : ''}</td>
    </tr>`).join('') + '</tbody></table>';
}

function docRows(docs) {
  return docs.map(d => `
    <div class="doc-row">
      <div class="doc-icon">${iconFor(d.name, d.mime_type)}</div>
      <div class="doc-main">
        <div class="doc-name"><a href="#/data-room/${d.folder_id}" title="Open folder">${esc(d.name)}</a></div>
        <div class="doc-meta">v${d.current_version || 1} · ${fmtBytes(d.current_size ?? d.size_bytes)} · ${fmtDate(d.updated_at)} · ${esc(d.mime_type)}${d.effective ? ' · ' + levelPill(d.effective) : ''}</div>
      </div>
      <div class="doc-actions">
        <button class="btn small" data-preview="${d.id}">Preview</button>
        ${['download', 'full'].includes(d.effective) ? `<button class="btn small" data-download="${d.id}">Download</button>` : ''}
      </div>
    </div>`).join('');
}

document.addEventListener('click', async (e) => {
  const pv = e.target.closest('[data-preview]');
  const dl = e.target.closest('[data-download]');
  if (pv) return openPreview(+pv.dataset.preview);
  if (dl) return downloadDoc(+dl.dataset.download);
});

async function downloadDoc(id) {
  try {
    const r = await api(`/api/documents/${id}/download-url`, { method: 'POST' });
    const a = document.createElement('a');
    a.href = r.url; a.download = ''; document.body.appendChild(a); a.click(); a.remove();
  } catch (err) { alert(err.message); }
}

/* ------------------------------- data room ------------------------------- */
route('data-room', async (app, params, rest) => {
  const activeFolder = rest[0] ? +rest[0] : null;
  app.innerHTML = shell('data-room', '<div class="boot">Loading…</div>');
  try {
    const [tree, docs] = await Promise.all([api('/api/folders/tree'), api('/api/documents?limit=500')]);
    state.data.docs = docs.documents;
    state.data.tags = docs.tags;
    const isAdm = ['SUPER_ADMIN', 'ADMIN'].includes(state.user.role);
    const childrenOf = (pid) => tree.folders.filter(f => (f.parent_id || null) === pid || String(f.parent_id || 'null') === String(pid ?? 'null'));
    const treeHtml = (pid, depth = 0) => childrenOf(pid).map(f => `
      <div class="tree-item ${f.id === activeFolder ? 'active' : ''}" data-folder="${f.id}" style="margin-left:${depth * 0}px">
        <span class="tw">${childrenOf(f.id).length ? '▸' : '·'}</span><span class="folder-ic">${FOLDER_SVG}</span><span>${esc(f.name)}</span>
      </div>
      <div class="tree-children">${treeHtml(f.id, depth + 1)}</div>`).join('');
    const folderDocs = activeFolder ? docs.documents.filter(d => d.folder_id === activeFolder) : docs.documents;
    const folder = tree.folders.find(f => f.id === activeFolder);
    app.innerHTML = shell('data-room', `
      <div class="page-head"><div><h1>Data Room</h1><div class="sub">${activeFolder ? esc(folder ? folder.path : '') : 'All documents you are authorized to see'} · ${folderDocs.length} document(s)</div></div>
      ${isAdm ? `<button class="btn primary" id="new-folder-btn">+ New folder</button>` : ''}</div>
      <div class="toolbar">
        <input type="search" id="search-box" placeholder="Search file names, descriptions, tags… (results respect your permissions)">
        <select id="tag-filter"><option value="">All tags</option>${docs.tags.map(t => `<option value="${esc(t.name)}">${esc(t.name)} (${t.count})</option>`).join('')}</select>
        ${isAdm && activeFolder ? `<button class="btn primary" id="upload-btn">↑ Upload document</button>` : ''}
      </div>
      <div class="dr">
        <div class="tree">${treeHtml(null) || '<div class="empty">No folders</div>'}</div>
        <div class="doc-list" id="doc-list">${folderDocs.length ? docRows(folderDocs) : '<div class="empty">No documents here — or none shared with you.</div>'}</div>
      </div>
      <div id="modal-root"></div>`);
    $$('.tree-item').forEach(el => el.addEventListener('click', () => { location.hash = '#/data-room/' + el.dataset.folder; }));
    $('#tag-filter').addEventListener('change', () => filterDocs());
    $('#search-box').addEventListener('input', debounce(async () => {
      const q = $('#search-box').value.trim();
      if (!q) { $('#doc-list').innerHTML = folderDocs.length ? docRows(folderDocs) : '<div class="empty">No documents.</div>'; return; }
      const r = await api('/api/dashboard/search?q=' + encodeURIComponent(q));
      const all = r.documents;
      $('#doc-list').innerHTML = all.length ? docRows(all) : '<div class="empty">No results you are authorized to see.</div>';
    }, 300));
    function filterDocs() {
      const t = $('#tag-filter').value;
      const list = t ? state.data.docs.filter(d => (d.tags || []).includes(t)) : folderDocs;
      $('#doc-list').innerHTML = list.length ? docRows(list) : '<div class="empty">No documents.</div>';
    }
    const nf = $('#new-folder-btn');
    if (nf) nf.addEventListener('click', () => newFolderModal(activeFolder));
    const ub = $('#upload-btn');
    if (ub) ub.addEventListener('click', () => uploadModal(activeFolder));
  } catch (err) { app.innerHTML = shell('data-room', alertHtml('error', err.message)); }
});

function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function modal(html) {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-bg"><div class="modal">${html}</div></div>`;
  $('.modal-bg').addEventListener('click', (e) => { if (e.target.classList.contains('modal-bg')) root.innerHTML = ''; });
  return root;
}

function newFolderModal(parentId) {
  const m = modal(`<h2>New folder</h2><div id="m-msg"></div>
    <form id="m-form"><label>Name</label><input name="name" required maxlength="200">
    <label>Description</label><textarea name="description" rows="2"></textarea>
    <div class="row"><button type="button" class="btn" id="m-cancel">Cancel</button><button class="btn primary" type="submit">Create</button></div></form>`);
  $('#m-cancel').onclick = () => m.innerHTML = '';
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/folders', { method: 'POST', body: { name: fd.get('name'), description: fd.get('description'), parentId } });
      m.innerHTML = ''; render();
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
  $('#m-cancel').onclick = () => m.innerHTML = '';
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    fd.append('folderId', folderId);
    try {
      await api('/api/documents/upload', { method: 'POST', body: fd });
      m.innerHTML = ''; render();
    } catch (err) { $('#m-msg').innerHTML = alertHtml('error', err.message); }
  });
}

/* ------------------------------- preview ------------------------------- */
let pdfDoc = null;
async function openPreview(docId) {
  try {
    const r = await api(`/api/documents/${docId}/preview-url`, { method: 'POST' });
    const meta = await api(`/api/documents/${docId}/versions`);
    const doc = meta.document;
    const wm = await api('/api/admin/settings').then(s => s.watermark).catch(() => null);
    const wmLines = wm ? [wm.text, state.user.fullName, state.user.email, new Date().toISOString()].filter((x, i) => wm.enabled && [true, wm.includeInvestor, wm.includeEmail, wm.includeTimestamp][i]) : [];
    const mime = r.mime || doc.mime_type;
    let body = '';
    if (mime === 'application/pdf') {
      body = `<div class="preview-body" id="pv-body"><div class="boot" style="color:#9aa3b5">Rendering PDF…</div></div>`;
      showPreview(doc, r.url, body, wmLines, 'pdf');
    } else if (mime.startsWith('image/')) {
      body = `<div class="preview-body"><div class="pdf-page-wrap" style="box-shadow:none"><img class="img-preview" src="${r.url}"><div class="wm-layer">${wmSpan(wmLines)}</div></div></div>`;
      showPreview(doc, r.url, body, wmLines, 'image');
    } else if (mime === 'text/plain' || mime === 'text/csv') {
      const txt = await (await fetch(r.url)).text();
      body = `<div class="preview-body"><div class="text-preview">${esc(txt.slice(0, 200000))}<div class="wm-layer">${wmSpan(wmLines)}</div></div></div>`;
      showPreview(doc, r.url, body, wmLines, 'text');
    } else {
      body = `<div class="preview-body"><div class="card" style="max-width:520px;text-align:center">
        <p style="font-size:15px">Preview is not available for <b>${esc(mime)}</b> files.</p>
        <p class="muted">Use the secure download button instead. The file is served via a short-lived signed URL and watermarked where supported.</p>
        <button class="btn primary" id="pv-download">Download securely</button></div></div>`;
      showPreview(doc, r.url, body, wmLines, 'none');
      $('#pv-download').onclick = () => downloadDoc(docId);
    }
  } catch (err) { alert(err.message); }
}
function wmSpan(lines) {
  if (!lines || !lines.length) return '';
  return `<span style="font-size:22px">${lines.map(esc).join('<br>')}</span>`;
}
function showPreview(doc, url, bodyHtml, wmLines, kind) {
  document.body.insertAdjacentHTML('beforeend', `
    <div class="preview-overlay" id="pv">
      <div class="preview-bar">
        <span class="mono" style="color:var(--teal);font-size:10px;letter-spacing:.14em">SECURE</span><div class="title">${esc(doc.name)} — secure preview (v${doc.current_version_id ? '' : ''}${esc(String(doc.current_version || ''))})</div>
        ${kind === 'pdf' ? `
          <button class="btn small" id="pv-prev">‹ Prev</button>
          <span class="mono" id="pv-page">—</span>
          <button class="btn small" id="pv-next">Next ›</button>
          <button class="btn small" id="pv-zoom-out">−</button>
          <span class="mono" id="pv-zoom">100%</span>
          <button class="btn small" id="pv-zoom-in">+</button>
          <input id="pv-search" placeholder="Search in document…" style="width:180px">
        ` : ''}
        <button class="btn small" id="pv-dl">Download</button>
        <button class="btn small" id="pv-close">✕ Close</button>
      </div>
      ${bodyHtml}
    </div>`);
  $('#pv-close').onclick = () => { $('#pv').remove(); pdfDoc = null; };
  $('#pv-dl').onclick = () => downloadDoc(doc.id);
  if (kind === 'pdf') renderPdf(url, wmLines);
}

async function renderPdf(url, wmLines) {
  if (!window.pdfjsLib) { $('#pv-body').innerHTML = '<div class="empty">PDF renderer unavailable.</div>'; return; }
  pdfjsLib.GlobalWorkerOptions.workerSrc = '/vendor/pdfjs/pdf.worker.min.js';
  const body = $('#pv-body');
  let zoom = 1.0, pageNum = 1, textItems = [];
  pdfDoc = await pdfjsLib.getDocument(url).promise;
  async function renderPage(n) {
    pageNum = Math.max(1, Math.min(n, pdfDoc.numPages));
    body.innerHTML = '';
    const page = await pdfDoc.getPage(pageNum);
    const viewport = page.getViewport({ scale: zoom * (window.devicePixelRatio > 1 ? 1.4 : 1) });
    const canvas = document.createElement('canvas');
    canvas.width = viewport.width; canvas.height = viewport.height;
    const wrap = document.createElement('div');
    wrap.className = 'pdf-page-wrap';
    wrap.style.width = viewport.width / (window.devicePixelRatio > 1 ? 1.4 : 1) + 'px';
    const wm = document.createElement('div');
    wm.className = 'wm-layer';
    wm.innerHTML = wmSpan(wmLines);
    wrap.appendChild(canvas); wrap.appendChild(wm);
    body.appendChild(wrap);
    await page.render({ canvasContext: canvas.getContext('2d'), viewport }).promise;
    const tc = await page.getTextContent();
    textItems = tc.items.map(i => i.str);
    $('#pv-page').textContent = `Page ${pageNum} / ${pdfDoc.numPages}`;
  }
  await renderPage(1);
  $('#pv-prev').onclick = () => renderPage(pageNum - 1);
  $('#pv-next').onclick = () => renderPage(pageNum + 1);
  $('#pv-zoom-in').onclick = () => { zoom = Math.min(2.5, zoom + 0.2); renderPage(pageNum); $('#pv-zoom').textContent = Math.round(zoom * 100) + '%'; };
  $('#pv-zoom-out').onclick = () => { zoom = Math.max(0.5, zoom - 0.2); renderPage(pageNum); $('#pv-zoom').textContent = Math.round(zoom * 100) + '%'; };
  $('#pv-search').addEventListener('input', debounce(() => {
    const q = $('#pv-search').value.toLowerCase();
    const hit = textItems.findIndex(t => t.toLowerCase().includes(q));
    if (q && hit >= 0) { /* simple highlight: jump to page containing term */ }
    if (q) {
      // find first page containing the term
      (async () => {
        for (let p = 1; p <= pdfDoc.numPages; p++) {
          const pg = await pdfDoc.getPage(p);
          const tc = await pg.getTextContent();
          if (tc.items.some(i => i.str.toLowerCase().includes(q))) { renderPage(p); return; }
        }
      })();
    }
  }, 400));
}

/* ------------------------------- investors ------------------------------- */
route('investors', async (app) => {
  app.innerHTML = shell('investors', '<div class="boot">Loading…</div>');
  try {
    const { users } = await api('/api/users');
    app.innerHTML = shell('investors', `
      <div class="page-head"><div><h1>Investors & Users</h1><div class="sub">${users.length} account(s) · deny-by-default access</div></div>
      <button class="btn primary" id="invite-btn">+ Invite investor</button></div>
      <div class="card"><table class="data">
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
            <button class="btn small" data-reset="${u.id}">Reset access</button>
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
  const m = modal(`<h2>Invite investor</h2><div id="m-msg"></div>
    <form id="m-form">
      <label>Full name</label><input name="fullName" required maxlength="200">
      <label>Email</label><input name="email" type="email" required>
      <label>Organization</label><input name="organization" maxlength="200">
      <label>Role</label><select name="role"><option>INVESTOR</option><option>VIEWER</option><option>ADMIN</option></select>
      <div class="row"><button type="button" class="btn" id="m-cancel">Cancel</button><button class="btn primary" type="submit">Send invitation</button></div>
    </form>`);
  $('#m-cancel').onclick = () => m.innerHTML = '';
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/users/invite', { method: 'POST', body: Object.fromEntries(fd) });
      m.innerHTML = ''; render();
    } catch (err) { $('#m-msg').innerHTML = alertHtml('error', err.message); }
  });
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
  $('#m-cancel').onclick = () => m.innerHTML = '';
  $('#m-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = {
      fullName: fd.get('fullName'), organization: fd.get('organization'), role: fd.get('role'),
      accessStartsAt: fd.get('accessStartsAt') || null, accessExpiresAt: fd.get('accessExpiresAt') || null,
    };
    try { await api('/api/users/' + id, { method: 'PATCH', body }); m.innerHTML = ''; render(); }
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
  $('#m-close').onclick = () => m.innerHTML = '';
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
    const isAdm = ['SUPER_ADMIN', 'ADMIN'].includes(state.user.role);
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
          ${activityTable(events, true)}</div>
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
      <div class="card">${activityTable(events, true)}</div>`);
  } catch (err) { app.innerHTML = shell('security', alertHtml('error', err.message)); }
});

/* ------------------------------- settings ------------------------------- */
route('settings', async (app) => {
  app.innerHTML = shell('settings', '<div class="boot">Loading…</div>');
  try {
    const isAdm = ['SUPER_ADMIN', 'ADMIN'].includes(state.user.role);
    const s = await api('/api/admin/settings');
    const wm = s.watermark;
    app.innerHTML = shell('settings', `
      <div class="page-head"><div><h1>Settings</h1><div class="sub">Account security & data-room configuration</div></div>
      <div class="grid cols-2">
        <div class="card"><h3>My account</h3><dl class="kv">
          <dt>Name</dt><dd>${esc(state.user.fullName)}</dd><dt>Email</dt><dd>${esc(state.user.email)}</dd>
          <dt>Role</dt><dd>${esc(state.user.role)}</dd><dt>2FA</dt><dd>${state.user.totpEnabled ? 'enabled' : 'not enabled'} ${state.user.totpEnabled ? `<button class="btn small danger" id="2fa-disable">Disable</button>` : `<button class="btn small" id="2fa-setup">Set up 2FA</button>`}</dd>
        </dl>
        <div style="margin-top:12px"><a class="btn" href="#/change-password">Change password</a></div>
        <div id="2fa-box"></div></div>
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
    const su = $('#2fa-setup');
    if (su) su.onclick = async () => {
      const r = await api('/api/auth/2fa/setup', { method: 'POST' });
      $('#2fa-box').innerHTML = `<div class="alert info">Scan this QR or enter the secret in your authenticator app, then confirm with a code.
        ${r.qr ? `<div style="text-align:center;margin:8px"><img src="${r.qr}" width="160"></div>` : ''}
        <div class="mono" style="word-break:break-all">${esc(r.secret)}</div>
        <form id="2fa-confirm" style="margin-top:8px"><label>6-digit code</label><input name="code" inputmode="numeric" maxlength="6" required>
        <button class="btn primary" style="margin-top:8px">Confirm & enable 2FA</button></form></div>`;
      $('#2fa-confirm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try { await api('/api/auth/2fa/confirm', { method: 'POST', body: { code: new FormData(e.target).get('code') } }); location.hash = '#/settings'; render(); }
        catch (err) { alert(err.message); }
      });
    };
    const dis = $('#2fa-disable');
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
  await ensureCsrf();
  try {
    const r = await api('/api/auth/me');
    state.user = r.user;
  } catch { state.user = null; }
  if (!location.hash) location.hash = '#/dashboard';
  render();
})();
