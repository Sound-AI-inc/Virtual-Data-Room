'use strict';
const express = require('express');
const config = require('../config');
const db = require('../db');
const { hashPassword, verifyPassword, randomToken, hashToken, signPayload, verifySignedPayload, validatePasswordPolicy } = require('../services/crypto');
const totp = require('../services/totp');
const { audit, securityEvent } = require('../services/audit');
const { requireAuth } = require('../middleware/auth');
const { checkLoginAllowed, recordFailedLogin, clearLoginAttempts, isEmail, isNonEmptyString, sessionCookieOpts, csrfCookieOpts, issueCsrfCookie } = require('../middleware/security');
const mailer = require('../services/mailer');

const router = express.Router();

// CSRF token endpoint: returns a fresh token in the body. Clients call this
// before POST/PUT/DELETE and send it back in the X-CSRF-Token header. No cookie
// is involved, so it works reliably in cross-site iframe embedding (e2b preview).
router.get('/csrf', (req, res) => {
  const token = require('crypto').randomBytes(24).toString('hex');
  res.json({ csrfToken: token });
});

function sessionCookie(req, res, token, maxAgeMs) {
  res.cookie('vdr_session', token, { ...sessionCookieOpts(req), maxAge: maxAgeMs });
}
function clearSessionCookie(req, res) {
  res.clearCookie('vdr_session', sessionCookieOpts(req));
}

async function createSession(req, res, user) {
  const token = randomToken(32);
  const now = new Date();
  const idle = new Date(now.getTime() + config.sessionIdleTimeoutMinutes * 60000);
  const absolute = new Date(now.getTime() + config.sessionAbsoluteTimeoutHours * 3600000);
  await db.query(
    `INSERT INTO sessions (token_hash, user_id, expires_at, absolute_expires_at, ip, user_agent)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [hashToken(token), user.id, idle.toISOString(), absolute.toISOString(),
     req.ip || null, (req.headers['user-agent'] || '').slice(0, 512)]
  );
  await db.query(`UPDATE users SET last_login_at = ?, last_login_ip = ?, status = CASE WHEN status = 'invited' THEN 'active' ELSE status END, updated_at = ? WHERE id = ?`,
    [now.toISOString(), req.ip || null, now.toISOString(), user.id]);
  sessionCookie(req, res, token, config.sessionAbsoluteTimeoutHours * 3600000);
  return token;
}
function sendSessionToken(res, token) {
  res.setHeader('X-Session-Token', token);
}

function publicUser(u) {
  return {
    id: u.id, email: u.email, fullName: u.full_name, organization: u.organization,
    role: u.role, status: u.status, mustChangePassword: !!u.must_change_password,
    passwordManaged: config.isManagedSuperAdmin(u.email),
    totpEnabled: !!u.totp_enabled, accessStartsAt: u.access_starts_at, accessExpiresAt: u.access_expires_at,
  };
}

/* ------------------------------- login ------------------------------- */
router.post('/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!isEmail(email) || typeof password !== 'string' || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  const normEmail = String(email).toLowerCase().trim();
  const allowed = await checkLoginAllowed(req, normEmail);
  if (!allowed.allowed) {
    await securityEvent(req, 'login_blocked_lockout', { email: normEmail });
    res.setHeader('Retry-After', allowed.retryAfterSec);
    return res.status(429).json({ error: 'Too many failed attempts. Account temporarily locked.' });
  }

  const user = await db.queryOne(`SELECT * FROM users WHERE email = ?`, [normEmail]);
  // Generic error — never reveal whether the account exists.
  const fail = async (reason) => {
    await recordFailedLogin(req, normEmail);
    await audit(req, user ? { id: user.id, email: user.email } : null, 'login_failed', { targetType: 'user', targetName: normEmail, result: 'failure', details: { reason } });
    await securityEvent(req, 'failed_login', { userId: user ? user.id : null, email: normEmail });
    return res.status(401).json({ error: 'Invalid email or password.' });
  };

  if (!user) return fail('unknown_email');
  if (!verifyPassword(password, user.password_hash)) return fail('bad_password');
  if (user.status === 'suspended') {
    await audit(req, { id: user.id, email: user.email }, 'login_failed', { targetType: 'user', targetName: normEmail, result: 'failure', details: { reason: 'suspended' } });
    return res.status(403).json({ error: 'This account has been suspended. Contact the administrator.' });
  }

  await clearLoginAttempts(req, normEmail);

  if (user.totp_enabled) {
    // Issue a short-lived, HMAC-signed 2FA pre-auth ticket (5 minutes).
    const ticket = signPayload({ uid: user.id, purpose: '2fa', exp: Date.now() + 5 * 60 * 1000 });
    await audit(req, { id: user.id, email: user.email }, 'login_2fa_required', { targetType: 'user', targetId: user.id, targetName: normEmail });
    return res.json({ twoFactorRequired: true, ticket });
  }

  const sessionToken = await createSession(req, res, user);
  await audit(req, { id: user.id, email: user.email }, 'login', { targetType: 'user', targetId: user.id, targetName: normEmail });
  const fresh = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [user.id]);
  res.json({ user: publicUser(fresh), sessionToken });
});

router.post('/login/verify-2fa', async (req, res) => {
  const { ticket, code } = req.body || {};
  const payload = verifySignedPayload(ticket);
  if (!payload || payload.purpose !== '2fa' || Date.now() > payload.exp) {
    return res.status(401).json({ error: '2FA session expired. Please log in again.' });
  }
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [payload.uid]);
  if (!user || !user.totp_enabled) return res.status(401).json({ error: 'Invalid 2FA state.' });
  if (!totp.verify(code, user.totp_secret)) {
    await recordFailedLogin(req, user.email);
    await securityEvent(req, 'failed_2fa', { userId: user.id, email: user.email });
    await audit(req, { id: user.id, email: user.email }, 'login_failed', { targetType: 'user', targetId: user.id, targetName: user.email, result: 'failure', details: { reason: 'bad_2fa' } });
    return res.status(401).json({ error: 'Invalid 2FA code.' });
  }
  if (user.status === 'suspended') return res.status(403).json({ error: 'This account has been suspended.' });
  await clearLoginAttempts(req, user.email);
  const sessionToken = await createSession(req, res, user);
  await audit(req, { id: user.id, email: user.email }, 'login', { targetType: 'user', targetId: user.id, targetName: user.email, details: { via: 'password+totp' } });
  const fresh = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [user.id]);
  res.json({ user: publicUser(fresh), sessionToken });
});

/* ------------------------------- logout ------------------------------ */
router.post('/logout', requireAuth, async (req, res) => {
  await audit(req, req.user, 'logout', { targetType: 'user', targetId: req.user.id, targetName: req.user.email });
  if (req.session) await db.query(`DELETE FROM sessions WHERE token_hash = ?`, [req.session.tokenHash]);
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

router.get('/me', requireAuth, async (req, res) => {
  const fresh = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
  res.json({ user: publicUser(fresh) });
});

/* --------------------------- password change --------------------------- */
router.post('/change-password', requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (typeof newPassword !== 'string' || !newPassword) return res.status(400).json({ error: 'New password is required.' });
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
  if (!user) return res.status(401).json({ error: 'Authentication required.' });
  if (config.isManagedSuperAdmin(user.email)) {
    return res.status(403).json({ error: 'This password is managed in the deployment settings.' });
  }
  // Always require the current password — including the forced first-login change.
  if (typeof currentPassword !== 'string' || !verifyPassword(currentPassword, user.password_hash)) {
    await audit(req, req.user, 'password_change_failed', { targetType: 'user', targetId: user.id, result: 'failure' });
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }
  const errs = validatePasswordPolicy(newPassword);
  if (errs.length) return res.status(400).json({ error: errs.join(' ') });
  if (verifyPassword(newPassword, user.password_hash)) return res.status(400).json({ error: 'New password must differ from the current password.' });
  await db.query(`UPDATE users SET password_hash = ?, must_change_password = FALSE, updated_at = ? WHERE id = ?`,
    [hashPassword(newPassword), new Date().toISOString(), user.id]);
  // Revoke all other sessions after a password change
  await db.query(`DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, [user.id, req.session.tokenHash]);
  await audit(req, req.user, 'password_changed', { targetType: 'user', targetId: user.id });
  res.json({ ok: true });
});

/* --------------------------- password reset --------------------------- */
router.post('/forgot-password', async (req, res) => {
  const { email } = req.body || {};
  // Always respond identically to avoid account enumeration.
  const generic = res.json({ ok: true, message: 'If an account exists for this email, a reset link has been sent.' });
  if (!isEmail(email)) return generic;
  const normEmail = String(email).toLowerCase().trim();
  const user = await db.queryOne(`SELECT * FROM users WHERE email = ?`, [normEmail]);
  if (!user || user.status !== 'active' || config.isManagedSuperAdmin(user.email)) return generic;
  const token = randomToken(32);
  const expires = new Date(Date.now() + config.resetTokenTtlMinutes * 60000);
  await db.query(`INSERT INTO password_resets (user_id, token_hash, expires_at, ip) VALUES (?, ?, ?, ?)`,
    [user.id, hashToken(token), expires.toISOString(), req.ip || null]);
  const link = `${config.baseUrl}/#/reset-password?token=${encodeURIComponent(token)}`;
  const delivery = await mailer.send({
    to: user.email,
    subject: 'SoundAI VDR — Password reset',
    text: `A password reset was requested for your SoundAI VDR account.\n\nOpen this link within ${config.resetTokenTtlMinutes} minutes to set a new password:\n${link}\n\nIf you did not request this, ignore this message and contact your administrator.`,
  });
  await audit(req, { id: user.id, email: user.email }, 'password_reset_requested', {
    targetType: 'user', targetId: user.id, targetName: user.email, result: delivery.delivered ? 'success' : 'failure',
  });
  return generic;
});

router.post('/reset-password', async (req, res) => {
  const { token, password } = req.body || {};
  if (typeof token !== 'string' || !token) return res.status(400).json({ error: 'Reset token is required.' });
  const errs = validatePasswordPolicy(password);
  if (errs.length) return res.status(400).json({ error: errs.join(' ') });
  const row = await db.queryOne(`SELECT * FROM password_resets WHERE token_hash = ? AND used_at IS NULL`, [hashToken(token)]);
  if (!row || new Date(row.expires_at) < new Date()) {
    await securityEvent(req, 'invalid_reset_token', {});
    return res.status(400).json({ error: 'Reset link is invalid or has expired.' });
  }
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [row.user_id]);
  if (!user || config.isManagedSuperAdmin(user.email)) return res.status(400).json({ error: 'Reset link is invalid.' });
  await db.query(`UPDATE users SET password_hash = ?, must_change_password = FALSE, updated_at = ? WHERE id = ?`,
    [hashPassword(password), new Date().toISOString(), user.id]);
  await db.query(`UPDATE password_resets SET used_at = ? WHERE id = ?`, [new Date().toISOString(), row.id]);
  await db.query(`DELETE FROM sessions WHERE user_id = ?`, [user.id]);
  await audit(req, { id: user.id, email: user.email }, 'password_reset_completed', { targetType: 'user', targetId: user.id, targetName: user.email });
  res.json({ ok: true });
});

/* --------------------------- invitation accept --------------------------- */
router.get('/invite/:token', async (req, res) => {
  const inv = await db.queryOne(
    `SELECT email, full_name, organization, role, status, expires_at FROM invitations WHERE token_hash = ?`,
    [hashToken(req.params.token)]);
  if (!inv || inv.status !== 'pending' || new Date(inv.expires_at) < new Date()) {
    return res.status(404).json({ error: 'Invitation is invalid or has expired.' });
  }
  res.json({ email: inv.email, fullName: inv.full_name, organization: inv.organization, role: inv.role });
});

router.post('/invite/:token/accept', async (req, res) => {
  const { password, fullName } = req.body || {};
  const errs = validatePasswordPolicy(password);
  if (errs.length) return res.status(400).json({ error: errs.join(' ') });
  const inv = await db.queryOne(`SELECT * FROM invitations WHERE token_hash = ?`, [hashToken(req.params.token)]);
  if (!inv || inv.status !== 'pending' || new Date(inv.expires_at) < new Date()) {
    return res.status(404).json({ error: 'Invitation is invalid or has expired.' });
  }
  const now = new Date().toISOString();
  const user = await db.queryOne(
    `INSERT INTO users (email, password_hash, full_name, organization, role, status, must_change_password, invited_at, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'active', FALSE, ?, ?, ?, ?) ON CONFLICT(email) DO NOTHING RETURNING id`,
    [inv.email, hashPassword(password), isNonEmptyString(fullName, 200) ? fullName.trim() : inv.full_name,
     inv.organization, inv.role, now, inv.invited_by, now, now]);
  if (!user) return res.status(409).json({ error: 'An account already exists for this email.' });
  const userId = user.id;
  await db.query(`UPDATE invitations SET status = 'accepted', used_at = ? WHERE id = ?`, [now, inv.id]);
  await audit(req, { id: userId, email: inv.email }, 'invitation_accepted', { targetType: 'user', targetId: userId, targetName: inv.email });
  res.status(201).json({ ok: true, userId });
});

/* --------------------------------- 2FA --------------------------------- */
router.post('/2fa/setup', requireAuth, async (req, res) => {
  const secret = totp.generateSecret();
  await db.query(`UPDATE users SET totp_secret = ?, totp_enabled = FALSE, updated_at = ? WHERE id = ?`,
    [secret, new Date().toISOString(), req.user.id]);
  const uri = totp.otpauthUri(secret, req.user.email);
  let qr = null;
  try { qr = await require('qrcode').toDataURL(uri); } catch { /* QR optional */ }
  await audit(req, req.user, '2fa_setup_started', { targetType: 'user', targetId: req.user.id });
  res.json({ secret, uri, qr });
});

router.post('/2fa/confirm', requireAuth, async (req, res) => {
  const { code } = req.body || {};
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
  if (!user || !user.totp_secret || !totp.verify(code, user.totp_secret)) {
    return res.status(400).json({ error: 'Invalid 2FA code.' });
  }
  await db.query(`UPDATE users SET totp_enabled = TRUE, updated_at = ? WHERE id = ?`, [new Date().toISOString(), user.id]);
  await audit(req, req.user, '2fa_enabled', { targetType: 'user', targetId: user.id });
  res.json({ ok: true });
});

router.post('/2fa/disable', requireAuth, async (req, res) => {
  const { password } = req.body || {};
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.user.id]);
  if (!verifyPassword(password, user.password_hash)) return res.status(401).json({ error: 'Password is incorrect.' });
  await db.query(`UPDATE users SET totp_secret = NULL, totp_enabled = FALSE, updated_at = ? WHERE id = ?`,
    [new Date().toISOString(), user.id]);
  await audit(req, req.user, '2fa_disabled', { targetType: 'user', targetId: user.id });
  res.json({ ok: true });
});

/* ------------------------------ sessions ------------------------------ */
router.get('/sessions', requireAuth, async (req, res) => {
  const rows = await db.query(
    `SELECT token_hash, created_at, last_seen_at, expires_at, ip, user_agent FROM sessions WHERE user_id = ? AND revoked = FALSE ORDER BY last_seen_at DESC`,
    [req.user.id]);
  res.json({ sessions: rows.map(r => ({ ...r, token_hash: undefined, current: r.token_hash === undefined ? undefined : undefined, id: r.token_hash.slice(0, 8) })) });
});

module.exports = router;
