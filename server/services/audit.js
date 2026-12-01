'use strict';
/** Audit logging + security event logging. Append-only from the app's perspective. */
const db = require('../db');

function clientIp(req) {
  if (!req) return null;
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || req.socket?.remoteAddress || null;
}

async function audit(req, user, action, { targetType = null, targetId = null, targetName = null, result = 'success', details = null } = {}) {
  try {
    await db.query(
      `INSERT INTO audit_logs (user_id, user_email, action, target_type, target_id, target_name, ip, user_agent, result, details)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        user ? user.id : null,
        user ? user.email : null,
        action,
        targetType,
        targetId !== null ? Number(targetId) : null,
        targetName,
        clientIp(req),
        req ? (req.headers['user-agent'] || '').slice(0, 512) : null,
        result,
        details ? JSON.stringify(details) : null,
      ]
    );
  } catch (e) {
    console.error('[audit] failed to write audit log:', e.message);
  }
}

async function securityEvent(req, type, { userId = null, email = null, details = null } = {}) {
  try {
    await db.query(
      `INSERT INTO security_events (type, user_id, email, ip, details) VALUES (?, ?, ?, ?, ?)`,
      [type, userId, email, clientIp(req), details ? JSON.stringify(details) : null]
    );
  } catch (e) {
    console.error('[security] failed to write security event:', e.message);
  }
}

module.exports = { audit, securityEvent, clientIp };
