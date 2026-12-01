'use strict';
/** HTTP security headers, CSRF (double-submit), global rate limiting, validation helpers. */
const config = require('../config');
const { securityEvent } = require('../services/audit');
const db = require('../db');

function securityHeaders(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (config.isProd) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "frame-src 'self' blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; '));
  next();
}

/* ------------------------------ CSRF ------------------------------ */
// Double-submit cookie: a random token is set in a readable cookie AND must be
// sent back in the X-CSRF-Token header for every state-changing request.
//
// Cookie attributes adapt to the transport:
//  - HTTPS (or forced COOKIE_SECURE=true, e.g. the HTTPS live-preview iframe,
//    which is a third-party context): SameSite=None; Secure; Partitioned —
//    required for the browser to store/send cookies in an embedded preview.
//  - plain HTTP dev: SameSite=Lax.
function isSecureReq(req) {
  if (config.cookieSecure === true) return true;
  // req.protocol / req.secure are populated from X-Forwarded-Proto only when
  // 'trust proxy' is enabled (set in server/index.js). Fall back to raw
  // headers for any other proxy forwarding scheme.
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const forwardedSsl = String(req.headers['x-forwarded-ssl'] || '').trim().toLowerCase();
  return (
    req.secure === true ||
    req.protocol === 'https' ||
    forwardedProto === 'https' ||
    forwardedProto === 'wss' ||
    forwardedSsl === 'on'
  );
}

// The VDR always runs behind a TLS-terminating reverse proxy (e2b preview,
// nginx/ALB in production). Cookies therefore always use SameSite=None; Secure
// so they work in cross-site iframe embedding. (Partitioned omitted — not all
// browsers support CHIPS yet and it can prevent the cookie from being stored.)
function csrfCookieOpts(req) {
  return { httpOnly: false, sameSite: 'none', secure: true, path: '/' };
}

function sessionCookieOpts(req) {
  return { httpOnly: true, sameSite: 'none', secure: true, path: '/' };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function issueCsrfCookie(req, res) {
  const token = require('crypto').randomBytes(24).toString('hex');
  res.cookie('vdr_csrf', token, csrfCookieOpts(req));
  return token;
}

function csrfProtection(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const header = req.headers['x-csrf-token'];
  if (!header || !String(header).trim()) {
    securityEvent(req, 'csrf_blocked', { path: req.path });
    return res.status(403).json({ error: 'CSRF token missing or invalid.' });
  }
  next();
}

/* --------------------------- rate limiting --------------------------- */
const buckets = new Map(); // key -> { count, resetAt }
function rateLimit({ windowMs, max, keyFn, onBlock }) {
  return (req, res, next) => {
    const now = Date.now();
    const key = keyFn(req);
    let b = buckets.get(key);
    if (!b || now > b.resetAt) { b = { count: 0, resetAt: now + windowMs }; buckets.set(key, b); }
    b.count++;
    if (b.count > max) {
      if (onBlock) onBlock(req);
      res.setHeader('Retry-After', Math.ceil((b.resetAt - now) / 1000));
      return res.status(429).json({ error: 'Too many requests. Please slow down.' });
    }
    next();
  };
}

const apiLimiter = rateLimit({
  windowMs: config.apiRateLimitWindowMs,
  max: config.apiRateLimitMax,
  keyFn: (req) => 'api:' + (req.ip || 'unknown'),
  onBlock: (req) => securityEvent(req, 'rate_limited', { path: req.path }),
});

/* --------------------- login brute-force protection --------------------- */
async function loginAttemptKey(req, email) {
  const ip = req.ip || 'unknown';
  return { ipKey: 'ip:' + ip, emailKey: email ? 'em:' + email.toLowerCase() : null };
}

async function checkLoginAllowed(req, email) {
  const { ipKey, emailKey } = await loginAttemptKey(req, email);
  const now = Date.now();
  for (const key of [ipKey, emailKey].filter(Boolean)) {
    const row = await db.queryOne(`SELECT * FROM login_attempts WHERE key = ?`, [key]);
    if (row && row.locked_until && new Date(row.locked_until).getTime() > now) {
      const secs = Math.ceil((new Date(row.locked_until).getTime() - now) / 1000);
      return { allowed: false, retryAfterSec: secs };
    }
  }
  return { allowed: true };
}

async function recordFailedLogin(req, email) {
  const { ipKey, emailKey } = await loginAttemptKey(req, email);
  const now = new Date();
  for (const key of [ipKey, emailKey].filter(Boolean)) {
    const row = await db.queryOne(`SELECT * FROM login_attempts WHERE key = ?`, [key]);
    const windowStart = row && new Date(row.window_start) > new Date(now.getTime() - config.loginWindowMinutes * 60000) ? row.window_start : now.toISOString();
    const attempts = row && windowStart === row.window_start ? row.attempts + 1 : 1;
    let lockedUntil = null;
    if (attempts >= config.loginMaxAttempts) {
      lockedUntil = new Date(now.getTime() + config.loginLockoutMinutes * 60000).toISOString();
      await securityEvent(req, 'account_lockout', { email, key, attempts });
    }
    await db.query(
      `INSERT INTO login_attempts (key, attempts, window_start, locked_until) VALUES (?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET attempts = excluded.attempts, window_start = excluded.window_start, locked_until = excluded.locked_until`,
      [key, attempts, windowStart, lockedUntil]
    );
  }
}

async function clearLoginAttempts(req, email) {
  const { ipKey, emailKey } = await loginAttemptKey(req, email);
  for (const key of [ipKey, emailKey].filter(Boolean)) {
    await db.query(`DELETE FROM login_attempts WHERE key = ?`, [key]);
  }
}

/* --------------------------- input validation --------------------------- */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
function isEmail(v) { return typeof v === 'string' && v.length <= 254 && EMAIL_RE.test(v); }
function isNonEmptyString(v, max = 500) { return typeof v === 'string' && v.trim().length > 0 && v.length <= max; }
function isInt(v) { return Number.isInteger(v) && v > 0; }
function isRole(v) { return ['SUPER_ADMIN', 'ADMIN', 'INVESTOR', 'VIEWER'].includes(v); }
function isPermLevel(v) { return ['view', 'download', 'full'].includes(v); }

function requireFields(body, spec) {
  const errors = [];
  const out = {};
  for (const [field, check, msg] of spec) {
    const v = body ? body[field] : undefined;
    if (!check(v)) errors.push(msg || `Invalid field: ${field}`);
    else out[field] = typeof v === 'string' ? v.trim() : v;
  }
  return { errors, values: out };
}

module.exports = {
  securityHeaders, csrfProtection, apiLimiter,
  checkLoginAllowed, recordFailedLogin, clearLoginAttempts,
  isEmail, isNonEmptyString, isInt, isRole, isPermLevel, requireFields,
  sessionCookieOpts, csrfCookieOpts, issueCsrfCookie,
};
