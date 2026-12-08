'use strict';
const express = require('express');
const config = require('../config');
const db = require('../db');
const { randomToken, hashToken, hashPassword, validatePasswordPolicy } = require('../services/crypto');
const { audit } = require('../services/audit');
const { requireAuth, requireAdmin, canManageTarget } = require('../middleware/auth');
const { isEmail, isNonEmptyString, isRole } = require('../middleware/security');
const mailer = require('../services/mailer');

const router = express.Router();
router.use(requireAuth, requireAdmin);

function publicUser(u) {
  return {
    id: u.id, email: u.email, fullName: u.full_name, organization: u.organization, role: u.role,
    status: u.status, invitedAt: u.invited_at, lastLoginAt: u.last_login_at, lastLoginIp: u.last_login_ip,
    passwordManaged: config.isManagedSuperAdmin(u.email),
    totpEnabled: !!u.totp_enabled, accessStartsAt: u.access_starts_at, accessExpiresAt: u.access_expires_at,
    createdAt: u.created_at,
  };
}

router.get('/', async (req, res) => {
  const { status, role, q } = req.query;
  let sql = `SELECT * FROM users WHERE 1=1`;
  const params = [];
  if (status) { sql += ` AND status = ?`; params.push(status); }
  if (role) { sql += ` AND role = ?`; params.push(role); }
  if (q) { sql += ` AND (LOWER(email) LIKE ? OR LOWER(full_name) LIKE ? OR LOWER(organization) LIKE ?)`; const n = `%${String(q).toLowerCase()}%`; params.push(n, n, n); }
  sql += ` ORDER BY created_at DESC`;
  const users = await db.query(sql, params);
  res.json({ users: users.map(publicUser) });
});

router.get('/:id', async (req, res) => {
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const perms = await db.query(
    `SELECT p.*, f.name AS folder_name, d.name AS document_name FROM permissions p
     LEFT JOIN folders f ON f.id = p.folder_id
     LEFT JOIN documents d ON d.id = p.document_id
     WHERE p.user_id = ? ORDER BY p.created_at DESC`, [user.id]);
  res.json({ user: publicUser(user), permissions: perms });
});

/* ------------------------------ invitations ------------------------------ */
async function createInvitation(req, res, { email, fullName, organization, role }) {
  const existing = await db.queryOne(`SELECT id, status FROM users WHERE email = ?`, [email]);
  if (existing) return res.status(409).json({ error: 'A user with this email already exists.' });
  const token = randomToken(32);
  const expires = new Date(Date.now() + config.inviteTokenTtlHours * 3600000);
  await db.query(
    `INSERT INTO invitations (email, full_name, organization, role, token_hash, expires_at, invited_by)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [email, fullName, organization || '', role, hashToken(token), expires.toISOString(), req.user.id]);
  const link = `${config.baseUrl}/#/accept-invite?token=${encodeURIComponent(token)}`;
  const delivery = await mailer.send({
    to: email,
    subject: 'You have been invited to the SoundAI Virtual Data Room',
    text: `Hello ${fullName},\n\nYou have been invited to access the confidential SoundAI Virtual Data Room as ${role}.\n\nSet your password within ${config.inviteTokenTtlHours} hours by opening:\n${link}\n\nThis link is confidential — do not forward it. All access is logged.`,
  });
  if (!delivery.delivered) return res.status(502).json({ error: 'Invitation email could not be delivered.' });
  await audit(req, req.user, 'user_invited', { targetType: 'user', targetName: email, details: { role, fullName, organization } });
  res.status(201).json({ ok: true, expiresAt: expires.toISOString() });
}

async function createTemporaryAccount(req, res, { email, fullName, organization, role }, password) {
  if (typeof password !== 'string') return res.status(400).json({ error: 'Temporary password must be a string.' });
  const errors = validatePasswordPolicy(password);
  if (password.length > 128) errors.push('Password must be at most 128 characters.');
  if (errors.length) return res.status(400).json({ error: errors.join(' ') });

  const now = new Date().toISOString();
  const user = await db.queryOne(
    `INSERT INTO users (email, password_hash, full_name, organization, role, status, must_change_password, invited_at, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'active', TRUE, ?, ?, ?, ?) ON CONFLICT(email) DO NOTHING RETURNING id`,
    [email, hashPassword(password), fullName, organization, role, now, req.user.id, now, now]);
  if (!user) return res.status(409).json({ error: 'A user with this email already exists.' });
  await audit(req, req.user, 'temporary_password_account_created', {
    targetType: 'user', targetId: user.id, targetName: email, details: { role },
  });
  res.status(201).json({ ok: true, userId: user.id });
}

router.post('/invite', async (req, res) => {
  const { email, fullName, organization, role, temporaryPassword } = req.body || {};
  if (!isEmail(email)) return res.status(400).json({ error: 'A valid email is required.' });
  if (!isNonEmptyString(fullName, 200)) return res.status(400).json({ error: 'Full name is required.' });
  if (!['ADMIN', 'INVESTOR', 'VIEWER'].includes(role)) return res.status(400).json({ error: 'Role must be ADMIN, INVESTOR or VIEWER.' });
  const invitee = {
    email: email.toLowerCase().trim(),
    fullName: fullName.trim(),
    organization: typeof organization === 'string' ? organization.trim().slice(0, 200) : '',
    role,
  };
  if (temporaryPassword !== undefined) return createTemporaryAccount(req, res, invitee, temporaryPassword);
  await createInvitation(req, res, invitee);
});

router.post('/:id/resend-invitation', async (req, res) => {
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!canManageTarget(req.user, user)) return res.status(403).json({ error: 'You cannot modify a Super Admin.' });
  if (user.status !== 'invited') return res.status(400).json({ error: 'User is not in invited status.' });
  const token = randomToken(32);
  const expires = new Date(Date.now() + config.inviteTokenTtlHours * 3600000);
  await db.query(`INSERT INTO invitations (email, full_name, organization, role, token_hash, expires_at, invited_by) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [user.email, user.full_name, user.organization, user.role, hashToken(token), expires.toISOString(), req.user.id]);
  const link = `${config.baseUrl}/#/accept-invite?token=${encodeURIComponent(token)}`;
  const delivery = await mailer.send({ to: user.email, subject: 'SoundAI VDR — Invitation (resent)', text: `Your SoundAI VDR invitation was resent.\n\nSet your password within ${config.inviteTokenTtlHours} hours:\n${link}` });
  if (!delivery.delivered) return res.status(502).json({ error: 'Invitation email could not be delivered.' });
  await audit(req, req.user, 'invitation_resent', { targetType: 'user', targetId: user.id, targetName: user.email });
  res.json({ ok: true });
});

/* --------------------------- status management --------------------------- */
async function setStatus(req, res, status, action) {
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!canManageTarget(req.user, user)) return res.status(403).json({ error: 'You cannot modify a Super Admin.' });
  if (user.id === req.user.id && status === 'suspended') return res.status(400).json({ error: 'You cannot suspend yourself.' });
  await db.query(`UPDATE users SET status = ?, updated_at = ? WHERE id = ?`, [status, new Date().toISOString(), user.id]);
  if (status === 'suspended') await db.query(`DELETE FROM sessions WHERE user_id = ?`, [user.id]);
  await audit(req, req.user, action, { targetType: 'user', targetId: user.id, targetName: user.email, details: { status } });
  res.json({ ok: true });
}

router.post('/:id/suspend', (req, res) => setStatus(req, res, 'suspended', 'user_suspended'));
router.post('/:id/reactivate', (req, res) => setStatus(req, res, 'active', 'user_reactivated'));

router.post('/:id/reset-access', async (req, res) => {
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!canManageTarget(req.user, user)) return res.status(403).json({ error: 'You cannot modify a Super Admin.' });
  if (config.isManagedSuperAdmin(user.email)) {
    return res.status(403).json({ error: 'This password is managed in the deployment settings.' });
  }
  await db.query(`DELETE FROM sessions WHERE user_id = ?`, [user.id]);
  await db.query(`UPDATE users SET must_change_password = 1, updated_at = ? WHERE id = ?`, [new Date().toISOString(), user.id]);
  await audit(req, req.user, 'access_reset', { targetType: 'user', targetId: user.id, targetName: user.email });
  res.json({ ok: true, note: 'All sessions revoked; user must set a new password on next login.' });
});

router.delete('/:id', async (req, res) => {
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!canManageTarget(req.user, user)) return res.status(403).json({ error: 'You cannot remove a Super Admin.' });
  if (user.id === req.user.id) return res.status(400).json({ error: 'You cannot remove yourself.' });
  await db.query(`DELETE FROM users WHERE id = ?`, [user.id]);
  await audit(req, req.user, 'user_removed', { targetType: 'user', targetId: user.id, targetName: user.email });
  res.json({ ok: true });
});

/* ------------------------------ update user ------------------------------ */
router.patch('/:id', async (req, res) => {
  const user = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!canManageTarget(req.user, user)) return res.status(403).json({ error: 'You cannot modify a Super Admin.' });
  const { fullName, organization, role, accessStartsAt, accessExpiresAt } = req.body || {};
  if (role !== undefined && !isRole(role)) return res.status(400).json({ error: 'Invalid role.' });
  if (role && role === 'SUPER_ADMIN' && req.user.role !== 'SUPER_ADMIN') return res.status(403).json({ error: 'Only a Super Admin can assign the Super Admin role.' });
  if (accessStartsAt !== undefined && accessStartsAt !== null && isNaN(Date.parse(accessStartsAt))) return res.status(400).json({ error: 'Invalid access start date.' });
  if (accessExpiresAt !== undefined && accessExpiresAt !== null && isNaN(Date.parse(accessExpiresAt))) return res.status(400).json({ error: 'Invalid access expiration date.' });
  if (accessExpiresAt && accessStartsAt && new Date(accessExpiresAt) <= new Date(accessStartsAt)) return res.status(400).json({ error: 'Expiration must be after start.' });
  await db.query(
    `UPDATE users SET full_name = COALESCE(?, full_name), organization = COALESCE(?, organization),
       role = COALESCE(?, role), access_starts_at = ?, access_expires_at = ?, updated_at = ? WHERE id = ?`,
    [isNonEmptyString(fullName, 200) ? fullName.trim() : null,
     typeof organization === 'string' ? organization.trim() : null,
     role || null,
     accessStartsAt !== undefined ? (accessStartsAt ? new Date(accessStartsAt).toISOString() : null) : user.access_starts_at,
     accessExpiresAt !== undefined ? (accessExpiresAt ? new Date(accessExpiresAt).toISOString() : null) : user.access_expires_at,
     new Date().toISOString(), user.id]);
  await audit(req, req.user, 'user_updated', { targetType: 'user', targetId: user.id, targetName: user.email, details: req.body });
  const fresh = await db.queryOne(`SELECT * FROM users WHERE id = ?`, [user.id]);
  res.json({ user: publicUser(fresh) });
});

module.exports = router;
