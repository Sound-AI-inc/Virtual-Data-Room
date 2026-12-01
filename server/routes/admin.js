'use strict';
const express = require('express');
const config = require('../config');
const db = require('../db');
const { audit } = require('../services/audit');
const { requireAuth, requireAdmin, requireSuperAdmin } = require('../middleware/auth');
const { search, visibleDocuments } = require('../services/authz');
const watermark = require('../services/watermark');
const { isNonEmptyString } = require('../middleware/security');

const router = express.Router();
router.use(requireAuth, requireAdmin);

/* ------------------------------ dashboard ------------------------------ */
router.get('/dashboard', async (req, res) => {
  const stats = {
    totalUsers: (await db.queryOne(`SELECT COUNT(*) AS c FROM users`)).c,
    activeInvestors: (await db.queryOne(`SELECT COUNT(*) AS c FROM users WHERE role IN ('INVESTOR','VIEWER') AND status = 'active'`)).c,
    pendingInvitations: (await db.queryOne(`SELECT COUNT(*) AS c FROM users WHERE status = 'invited'`)).c + (await db.queryOne(`SELECT COUNT(*) AS c FROM invitations WHERE status = 'pending'`)).c,
    suspendedUsers: (await db.queryOne(`SELECT COUNT(*) AS c FROM users WHERE status = 'suspended'`)).c,
    totalDocuments: (await db.queryOne(`SELECT COUNT(*) AS c FROM documents WHERE deleted_at IS NULL`)).c,
    totalVersions: (await db.queryOne(`SELECT COUNT(*) AS c FROM document_versions`)).c,
    totalFolders: (await db.queryOne(`SELECT COUNT(*) AS c FROM folders WHERE deleted_at IS NULL`)).c,
    storageBytes: (await db.queryOne(`SELECT COALESCE(SUM(size_bytes),0) AS c FROM document_versions`)).c,
  };
  const recentActivity = await db.query(
    `SELECT * FROM audit_logs ORDER BY ts DESC, id DESC LIMIT 15`);
  const recentUploads = await db.query(
    `SELECT a.*, u.email AS user_email FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
     WHERE a.action IN ('document_uploaded','document_version_created') ORDER BY a.ts DESC LIMIT 10`);
  const recentDownloads = await db.query(
    `SELECT a.*, u.email AS user_email FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
     WHERE a.action = 'document_downloaded' ORDER BY a.ts DESC LIMIT 10`);
  const securityEvents = await db.query(
    `SELECT * FROM security_events ORDER BY ts DESC, id DESC LIMIT 15`);
  const recentLogins = await db.query(
    `SELECT a.*, u.email AS user_email FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
     WHERE a.action IN ('login','login_failed','logout') ORDER BY a.ts DESC LIMIT 10`);
  res.json({ stats, recentActivity, recentUploads, recentDownloads, securityEvents, recentLogins });
});

/* ------------------------------- settings ------------------------------- */
router.get('/settings', async (req, res) => {
  const rows = await db.query(`SELECT key, value, updated_at FROM settings`);
  const settings = {};
  for (const r of rows) { try { settings[r.key] = JSON.parse(r.value); } catch { settings[r.key] = r.value; } }
  res.json({
    settings,
    watermark: await watermark.getWatermarkConfig(),
    security: {
      sessionIdleTimeoutMinutes: config.sessionIdleTimeoutMinutes,
      sessionAbsoluteTimeoutHours: config.sessionAbsoluteTimeoutHours,
      loginMaxAttempts: config.loginMaxAttempts,
      loginLockoutMinutes: config.loginLockoutMinutes,
      maxUploadBytes: config.maxUploadBytes,
      resetTokenTtlMinutes: config.resetTokenTtlMinutes,
      inviteTokenTtlHours: config.inviteTokenTtlHours,
      passwordMinLength: config.passwordMinLength,
      avScanConfigured: !!config.avScanCommand,
      httpsEnforced: config.isProd || config.baseUrl.startsWith('https://'),
    },
  });
});

router.put('/settings/watermark', requireAdmin, async (req, res) => {
  const allowed = ['enabled', 'text', 'includeInvestor', 'includeEmail', 'includeTimestamp', 'opacity'];
  const patch = {};
  for (const k of allowed) if (req.body && req.body[k] !== undefined) patch[k] = req.body[k];
  if (patch.text !== undefined && !isNonEmptyString(patch.text, 200)) return res.status(400).json({ error: 'Watermark text must be 1-200 characters.' });
  if (patch.opacity !== undefined && (typeof patch.opacity !== 'number' || patch.opacity < 0.05 || patch.opacity > 0.9)) return res.status(400).json({ error: 'Opacity must be between 0.05 and 0.9.' });
  const cfg = await watermark.setWatermarkConfig(patch, req.user.id);
  await audit(req, req.user, 'settings_changed', { targetType: 'settings', targetName: 'watermark', details: patch });
  res.json({ watermark: cfg });
});

router.post('/settings/test-watermark', requireAdmin, async (req, res) => {
  // returns the lines that would be stamped for the admin (self-watermark)
  const cfg = await watermark.getWatermarkConfig();
  res.json({ lines: watermark.watermarkLines(cfg, req.user) });
});

/* -------------------------------- search -------------------------------- */
router.get('/search', async (req, res) => {
  const q = String(req.query.q || '').trim();
  if (!q) return res.json({ folders: [], documents: [] });
  const result = await search(req.user, q);
  res.json(result);
});

/* --------------------------- security settings --------------------------- */
router.get('/security', requireAdmin, async (req, res) => {
  const lockouts = await db.query(
    `SELECT key, attempts, window_start, locked_until FROM login_attempts WHERE locked_until IS NOT NULL ORDER BY locked_until DESC LIMIT 50`);
  res.json({ lockouts });
});

module.exports = router;
