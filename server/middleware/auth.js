'use strict';
/**
 * Session authentication middleware.
 * Sessions are random 256-bit tokens; only their SHA-256 hash is stored.
 * Cookies are httpOnly + SameSite=Lax (+ Secure in production). Sessions
 * expire on idle timeout and hard absolute timeout; expired access windows
 * auto-suspend investors.
 */
const config = require('../config');
const db = require('../db');
const { hashToken } = require('../services/crypto');
const { checkAccessWindow, isAdmin } = require('../services/authz');
const { sessionCookieOpts } = require('./security');
const { audit, securityEvent } = require('../services/audit');

async function loadSession(req, res, next) {
  req.user = null;
  req.session = null;
  let raw = req.cookies ? req.cookies.vdr_session : null;
  // Fallback 1: Bearer token in Authorization header (works in cross-site iframes
  // where cookies are blocked, e.g. the e2b live preview).
  if (!raw) {
    const auth = req.headers.authorization || '';
    const m = /^Bearer\s+(.+)$/i.exec(auth);
    if (m) raw = m[1];
  }
  // Fallback 2: X-Session-Token header.
  if (!raw) raw = req.headers['x-session-token'] || null;
  if (!raw) return next();
  const tokenHash = hashToken(raw);
  const sess = await db.queryOne(
    `SELECT s.*, u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.revoked = FALSE`,
    [tokenHash]
  );
  if (!sess) {
    // unknown/expired token — clear cookie
    res.clearCookie('vdr_session', sessionCookieOpts(req));
    return next();
  }
  const now = new Date();
  if (new Date(sess.expires_at) < now || new Date(sess.absolute_expires_at) < now) {
    await db.query(`DELETE FROM sessions WHERE token_hash = ?`, [tokenHash]);
    res.clearCookie('vdr_session', sessionCookieOpts(req));
    await audit(req, { id: sess.user_id, email: sess.email }, 'session_expired', { targetType: 'session', result: 'expired' });
    return next();
  }
  // sliding expiration
  const newExpiry = new Date(now.getTime() + config.sessionIdleTimeoutMinutes * 60000);
  const capped = newExpiry < new Date(sess.absolute_expires_at) ? newExpiry : new Date(sess.absolute_expires_at);
  await db.query(`UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?`,
    [now.toISOString(), capped.toISOString(), tokenHash]);

  const user = {
    id: sess.user_id, email: sess.email, full_name: sess.full_name, organization: sess.organization,
    role: sess.role, status: sess.status, must_change_password: !!sess.must_change_password,
    totp_enabled: !!sess.totp_enabled, access_starts_at: sess.access_starts_at, access_expires_at: sess.access_expires_at,
  };

  // Automatic suspension when access window expires
  if (user.role !== 'SUPER_ADMIN' && user.access_expires_at && new Date(user.access_expires_at) <= now && user.status === 'active') {
    await db.query(`UPDATE users SET status = 'suspended', updated_at = ? WHERE id = ?`, [now.toISOString(), user.id]);
    await db.query(`DELETE FROM sessions WHERE user_id = ?`, [user.id]);
    await audit(req, user, 'access_expired_auto_suspend', { targetType: 'user', targetId: user.id, targetName: user.email });
    await securityEvent(req, 'access_expired_auto_suspend', { userId: user.id, email: user.email });
    res.clearCookie('vdr_session', sessionCookieOpts(req));
    return next();
  }

  req.user = user;
  req.session = { tokenHash };
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Authentication required.' });
  if (req.user.status !== 'active') {
    return res.status(403).json({ error: 'Account is not active. Contact the administrator.' });
  }
  const w = checkAccessWindow(req.user);
  if (!w.ok) {
    return res.status(403).json({ error: `Access denied: ${w.reason}.` });
  }
  // Force password change before anything else (except the auth endpoints needed to do it)
  if (req.user.must_change_password) {
    const fullPath = (req.originalUrl || req.path).split('?')[0];
    const allowed = ['/api/auth/change-password', '/api/auth/logout', '/api/auth/me'];
    if (!allowed.some(p => fullPath.startsWith(p))) {
      return res.status(403).json({ error: 'Password change required.', code: 'MUST_CHANGE_PASSWORD' });
    }
  }
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Authentication required.' });
    if (!roles.includes(req.user.role)) {
      audit(req, req.user, 'authorization_denied', { targetType: 'route', targetName: req.path, result: 'denied' });
      return res.status(403).json({ error: 'Insufficient privileges.' });
    }
    next();
  };
}

function requireAdmin(req, res, next) {
  return requireRole('SUPER_ADMIN', 'ADMIN')(req, res, next);
}

function requireSuperAdmin(req, res, next) {
  return requireRole('SUPER_ADMIN')(req, res, next);
}

/** Only SUPER_ADMIN may act on a SUPER_ADMIN target. */
function canManageTarget(actor, target) {
  if (actor.role === 'SUPER_ADMIN') return true;
  if (target && target.role === 'SUPER_ADMIN') return false;
  return true;
}

module.exports = { loadSession, requireAuth, requireRole, requireAdmin, requireSuperAdmin, canManageTarget, isAdmin };
