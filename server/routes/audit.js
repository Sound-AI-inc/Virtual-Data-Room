'use strict';
const express = require('express');
const db = require('../db');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { isAdmin } = require('../services/authz');

const router = express.Router();
router.use(requireAuth);

/* Audit log — admins see everything; investors only see their own activity */
router.get('/', async (req, res) => {
  const { action, userId, from, to, q, limit = 200, offset = 0 } = req.query;
  const where = [];
  const params = [];
  if (!isAdmin(req.user)) { where.push('user_id = ?'); params.push(req.user.id); }
  if (action) { where.push('action = ?'); params.push(action); }
  if (userId && isAdmin(req.user)) { where.push('user_id = ?'); params.push(+userId); }
  if (from) { where.push('ts >= ?'); params.push(new Date(from).toISOString()); }
  if (to) { where.push('ts <= ?'); params.push(new Date(to).toISOString()); }
  if (q) { where.push('(target_name LIKE ? OR user_email LIKE ? OR action LIKE ?)'); const n = `%${String(q)}%`; params.push(n, n, n); }
  const whereSql = where.length ? 'WHERE ' + where.join(' AND ') : '';
  const logs = await db.query(
    `SELECT * FROM audit_logs ${whereSql} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`,
    [...params, Math.min(+limit || 200, 1000), +offset || 0]);
  const total = await db.queryOne(`SELECT COUNT(*) AS c FROM audit_logs ${whereSql}`, params);
  res.json({ logs, total: total ? total.c : 0 });
});

/* Security events — admins only */
router.get('/security-events', requireAdmin, async (req, res) => {
  const { type, limit = 200 } = req.query;
  let sql = `SELECT * FROM security_events`;
  const params = [];
  if (type) { sql += ` WHERE type = ?`; params.push(type); }
  sql += ` ORDER BY ts DESC, id DESC LIMIT ?`;
  params.push(Math.min(+limit || 200, 1000));
  const events = await db.query(sql, params);
  const counts = await db.query(`SELECT type, COUNT(*) AS c FROM security_events GROUP BY type ORDER BY c DESC`);
  res.json({ events, counts });
});

/* Investor access analytics — admins only */
router.get('/analytics', requireAdmin, async (req, res) => {
  const since = new Date(Date.now() - 30 * 24 * 3600000).toISOString();
  const perInvestor = await db.query(
    `SELECT u.id, u.email, u.full_name, u.organization, u.status, u.last_login_at,
       COUNT(*) FILTER (WHERE a.action = 'document_preview') AS previews,
       COUNT(*) FILTER (WHERE a.action = 'document_downloaded') AS downloads,
       MAX(a.ts) AS last_activity
     FROM users u LEFT JOIN audit_logs a ON a.user_id = u.id AND a.ts >= ?
     WHERE u.role IN ('INVESTOR','VIEWER')
     GROUP BY u.id ORDER BY last_activity DESC NULLS LAST`, [since]);
  const topDocs = await db.query(
    `SELECT target_id, target_name, COUNT(*) AS views,
       COUNT(*) FILTER (WHERE action = 'document_downloaded') AS downloads
     FROM audit_logs WHERE action IN ('document_preview','document_downloaded') AND ts >= ? AND target_type = 'document'
     GROUP BY target_id, target_name ORDER BY views DESC LIMIT 10`, [since]);
  const folderActivity = await db.query(
    `SELECT d.folder_id, f.name AS folder_name, f.path,
       COUNT(*) FILTER (WHERE a.action = 'document_preview') AS previews,
       COUNT(*) FILTER (WHERE a.action = 'document_downloaded') AS downloads
     FROM audit_logs a JOIN documents d ON d.id = a.target_id AND a.target_type = 'document'
     JOIN folders f ON f.id = d.folder_id
     WHERE a.ts >= ? GROUP BY d.folder_id, f.name, f.path ORDER BY COUNT(*) DESC LIMIT 10`, [since]);
  const daily = await db.query(
    `SELECT substr(CAST(ts AS TEXT),1,10) AS day,
       COUNT(*) FILTER (WHERE action = 'document_preview') AS previews,
       COUNT(*) FILTER (WHERE action = 'document_downloaded') AS downloads,
       COUNT(*) FILTER (WHERE action = 'login') AS logins
     FROM audit_logs WHERE ts >= ? GROUP BY day ORDER BY day`, [since]);
  res.json({ perInvestor, topDocs, folderActivity, daily });
});

module.exports = router;
