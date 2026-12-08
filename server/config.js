'use strict';
/**
 * Central configuration. ALL secrets come from environment variables.
 * Nothing secret is ever hard-coded here.
 */
const path = require('path');
const fs = require('fs');
const os = require('os');

// Minimal .env loader (dev convenience): real deployments inject env vars via
// the secret store and never rely on a .env file. Existing env wins.
(function loadDotEnv() {
  try {
    const file = path.join(__dirname, '..', '.env');
    if (!fs.existsSync(file)) return;
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
      const m = line.trim().match(/^([A-Z0-9_]+)\s*=\s*(.*)$/);
      if (!m || line.trim().startsWith('#')) continue;
      if (process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  } catch { /* ignore */ }
})();

function optional(name, def) {
  const v = process.env[name];
  return v && v.trim() ? v.trim() : def;
}

function intEnv(name, def) {
  const v = parseInt(process.env[name] || '', 10);
  return Number.isFinite(v) ? v : def;
}

const ROOT = path.resolve(__dirname, '..');
const sessionSecret = optional('SESSION_SECRET');
const fileEncryptionKey = optional('FILE_ENCRYPTION_KEY');
const missing = [
  !sessionSecret && 'SESSION_SECRET',
  !fileEncryptionKey && 'FILE_ENCRYPTION_KEY',
].filter(Boolean);
if (missing.length) {
  throw new Error(`Missing required environment variables: ${missing.join(', ')} (see .env.example)`);
}
const serverless = process.env.VDR_SERVERLESS === '1';
const vercelHost = process.env.VERCEL_ENV === 'production'
  ? optional('VERCEL_PROJECT_PRODUCTION_URL', optional('VERCEL_URL'))
  : optional('VERCEL_URL');
const storageBackend = optional('STORAGE_BACKEND', serverless ? 'postgres' : 'filesystem');

const config = {
  env: optional('NODE_ENV', 'development'),
  port: intEnv('PORT', 8443),
  host: optional('HOST', '0.0.0.0'),

  // Public base URL (used for invitation / reset links). Must be HTTPS in production.
  baseUrl: optional('BASE_URL', serverless && vercelHost
    ? 'https://' + vercelHost
    : `http://localhost:${intEnv('PORT', 8443)}`),

  // Session cookie signing / HMAC secret for signed file URLs. Min 32 chars.
  sessionSecret,
  urlSigningSecret: optional('URL_SIGNING_SECRET', sessionSecret),

  // AES-256 key for file encryption at rest (hex, 64 chars / 32 bytes).
  // Generate with: node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
  fileEncryptionKey,

  // Initial super-admin password. NEVER committed to the repo; set via deployment secret.
  initialAdminPassword: optional('VDR_INITIAL_ADMIN_PASSWORD', null),
  managedSuperAdminPassword: optional('VDR_SUPER_ADMIN_PASSWORD', null),
  superAdminEmail: 'soundai.inc@gmail.com',
  isManagedSuperAdmin(email) {
    return Boolean(config.managedSuperAdminPassword && email === config.superAdminEmail);
  },

  // Database: set DATABASE_URL=postgres://user:pass@host:5432/vdr to use PostgreSQL.
  // Otherwise a local SQLite file is used (development / single-node).
  databaseUrl: optional('DATABASE_URL', null),
  databaseSchema: optional('DATABASE_SCHEMA', null),
  sqlitePath: optional('SQLITE_PATH', path.join(ROOT, 'data', 'vdr.db')),

  storageBackend,
  storageDir: optional('STORAGE_DIR', path.join(ROOT, 'storage', 'files')),
  tempDir: optional('TEMP_DIR', storageBackend === 'postgres'
    ? path.join(os.tmpdir(), 'soundai-vdr-uploads')
    : path.join(ROOT, 'storage', 'tmp')),

  maxUploadBytes: intEnv('MAX_UPLOAD_BYTES', 100 * 1024 * 1024), // 100 MB default
  allowedMimeTypes: (optional('ALLOWED_MIME_TYPES', '') ||
    'application/pdf,application/msword,application/vnd.openxmlformats-officedocument.wordprocessingml.document,' +
    'application/vnd.ms-excel,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,' +
    'application/vnd.ms-powerpoint,application/vnd.openxmlformats-officedocument.presentationml.presentation,' +
    'text/csv,text/plain,image/png,image/jpeg,image/gif,image/webp').split(',').map(s => s.trim()),

  // Sessions
  sessionIdleTimeoutMinutes: intEnv('SESSION_IDLE_TIMEOUT_MINUTES', 480), // 8h
  sessionAbsoluteTimeoutHours: intEnv('SESSION_ABSOLUTE_TIMEOUT_HOURS', 24),
  cookieSecure: optional('COOKIE_SECURE', 'auto') === 'true' ||
    (optional('COOKIE_SECURE', 'auto') === 'auto' && optional('NODE_ENV', 'development') === 'production'),

  // Brute-force protection
  loginMaxAttempts: intEnv('LOGIN_MAX_ATTEMPTS', 5),
  loginWindowMinutes: intEnv('LOGIN_WINDOW_MINUTES', 15),
  loginLockoutMinutes: intEnv('LOGIN_LOCKOUT_MINUTES', 30),

  // Password reset tokens
  resetTokenTtlMinutes: intEnv('RESET_TOKEN_TTL_MINUTES', 60),
  inviteTokenTtlHours: intEnv('INVITE_TOKEN_TTL_HOURS', 72),

  // Password policy
  passwordMinLength: intEnv('PASSWORD_MIN_LENGTH', 12),

  // Optional malware scanner: command run against the temp file, e.g. "clamscan --quiet <file>"
  avScanCommand: optional('AV_SCAN_COMMAND', null),

  // Mail transport. If SMTP_URL is unset, mail is written to the dev outbox (storage/mail).
  smtpUrl: optional('SMTP_URL', null),
  mailFrom: optional('MAIL_FROM', 'SoundAI VDR <no-reply@soundai.local>'),
  mailOutboxDir: optional('MAIL_OUTBOX_DIR', path.join(ROOT, 'storage', 'mail')),

  // Watermark defaults (admins can change at runtime via settings)
  watermarkText: optional('WATERMARK_TEXT', 'CONFIDENTIAL — SOUND AI'),

  trustProxy: optional('TRUST_PROXY', 'false') === 'true',

  // In-memory rate limit for all API routes (requests per window per IP)
  apiRateLimitWindowMs: intEnv('API_RATE_LIMIT_WINDOW_MS', 60_000),
  apiRateLimitMax: intEnv('API_RATE_LIMIT_MAX', 300),
};

if (config.fileEncryptionKey.length !== 64 || !/^[0-9a-f]+$/i.test(config.fileEncryptionKey)) {
  throw new Error('FILE_ENCRYPTION_KEY must be 64 hex characters (32 bytes). Generate: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
}
if (config.sessionSecret.length < 32 || config.sessionSecret === 'change-me-64-hex-chars-min-32') {
  throw new Error('SESSION_SECRET must be a random secret of at least 32 characters.');
}

config.isProd = config.env === 'production';
config.root = ROOT;
if (config.databaseUrl && !/^postgres(?:ql)?:\/\//i.test(config.databaseUrl)) {
  throw new Error('DATABASE_URL must use postgres:// or postgresql://.');
}
if (config.databaseSchema && !/^[a-z][a-z0-9_]{0,62}$/.test(config.databaseSchema)) {
  throw new Error('DATABASE_SCHEMA must be a lowercase PostgreSQL identifier.');
}
if (config.databaseSchema && !config.databaseUrl) {
  throw new Error('DATABASE_SCHEMA requires DATABASE_URL.');
}
if (!['filesystem', 'postgres'].includes(config.storageBackend)) {
  throw new Error('STORAGE_BACKEND must be filesystem or postgres.');
}
if (serverless && config.storageBackend !== 'postgres') {
  throw new Error('Set STORAGE_BACKEND=postgres in the Vercel function environment.');
}
if (config.storageBackend === 'postgres' && !config.databaseUrl) {
  throw new Error('STORAGE_BACKEND=postgres requires DATABASE_URL.');
}
if (config.isProd) {
  let baseUrl;
  try { baseUrl = new URL(config.baseUrl); } catch { /* checked below */ }
  if (baseUrl?.protocol !== 'https:') {
    throw new Error('BASE_URL must be a valid HTTPS URL in production.');
  }
}

module.exports = config;
