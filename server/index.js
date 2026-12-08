'use strict';
/**
 * SoundAI Secure Virtual Data Room — server entrypoint.
 *
 * API-first Express backend. Static SPA is served from /public.
 * All VDR files live outside the web root, encrypted at rest, and are only
 * reachable through short-lived, HMAC-signed URLs re-authorized per request.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');
const config = require('./config');
const db = require('./db');
const { securityHeaders, csrfProtection, apiLimiter } = require('./middleware/security');
const { loadSession } = require('./middleware/auth');
const { audit } = require('./services/audit');

const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const folderRoutes = require('./routes/folders');
const documentRoutes = require('./routes/documents');
const permissionRoutes = require('./routes/permissions');
const auditRoutes = require('./routes/audit');
const adminRoutes = require('./routes/admin');
const dashboardRoutes = require('./routes/dashboard');

const app = express();
app.set('trust proxy', config.trustProxy ? 1 : false);
app.disable('x-powered-by');

// Express 4 does not forward async rejections to the error handler — patch the
// router layer so every async handler failure lands in the central error handler
// instead of crashing the process.
const Layer = require('express/lib/router/layer');
const origHandleRequest = Layer.prototype.handle_request;
Layer.prototype.handle_request = function (req, res, next) {
  const fn = this.handle;
  if (fn.length > 3) return origHandleRequest.call(this, req, res, next);
  try {
    const ret = fn(req, res, next);
    if (ret && typeof ret.catch === 'function') ret.catch(next);
  } catch (err) { next(err); }
};

// The exported handler initializes the database before its first API request.
let dbReady;
function ensureDb() {
  if (!dbReady) {
    dbReady = db.init(require('./db/seed').seed).catch(error => {
      dbReady = null;
      throw error;
    });
  }
  return dbReady;
}

app.use(securityHeaders);
app.get('/api/health', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    await ensureDb();
    await db.queryOne('SELECT 1 AS ok');
    res.json({ ok: true, service: 'soundai-vdr', env: config.env, time: new Date().toISOString() });
  } catch (error) {
    console.error('[health] Database unavailable:', error.code || error.message);
    res.status(503).json({ ok: false, service: 'soundai-vdr' });
  }
});
app.use('/api', async (req, res, next) => {
  try {
    await ensureDb();
    next();
  } catch (error) {
    console.error('[startup] Database unavailable:', error.code || error.message);
    res.setHeader('Cache-Control', 'no-store');
    res.status(503).json({ error: 'The data room is temporarily unavailable.' });
  }
});
app.use('/api', express.json({ limit: '1mb' }), express.urlencoded({ extended: true, limit: '1mb' }),
  cookieParser(), apiLimiter, loadSession, csrfProtection);

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);
app.use('/api/folders', folderRoutes);
app.use('/api/documents', documentRoutes);
app.use('/api/permissions', permissionRoutes);
app.use('/api/audit', auditRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/dashboard', dashboardRoutes);

// Static vendor libs for the PDF previewer (pdf.js, served locally — no CDN)
const pdfjsPath = path.dirname(require.resolve('pdfjs-dist/package.json'));
app.use('/vendor/pdfjs', express.static(path.join(pdfjsPath, 'legacy', 'build'), { maxAge: '1h', index: false }));
app.use('/vendor/pdfjs/web', express.static(path.join(pdfjsPath, 'legacy', 'web'), { maxAge: '1h', index: false }));

// Static frontend SPA — serves Vite-built assets from dist/client in production,
// falls back to public/ in development
const clientDir = path.join(__dirname, '..', 'dist', 'client');
const publicDir = path.join(__dirname, '..', 'public');
const staticDir = config.isProd && fs.existsSync(clientDir) ? clientDir : publicDir;
app.get('/favicon.ico', (req, res) => res.redirect('/logo-icon-white.png'));
app.use(express.static(staticDir, { index: 'index.html', maxAge: 0 }));

// SPA fallback (client-side routes)
app.get(/^\/(?!api\/|vendor\/).*/, (req, res) => {
  res.sendFile(path.join(staticDir, 'index.html'));
});

// Central error handler — never leak internals
app.use((err, req, res, next) => {
  console.error('[error]', err.message);
  audit(req, req.user || null, 'server_error', { targetType: 'route', targetName: req.path, result: 'error', details: { message: err.message } }).catch(() => {});
  if (res.headersSent) return next(err);
  res.status(err.status || 500).json({ error: config.isProd ? 'Internal server error.' : err.message });
});

async function main() {
  await ensureDb();
  const port = config.port;
  app.listen(port, config.host, () => {
    console.log(`[soundai-vdr] listening on http://${config.host}:${port} (env=${config.env})`);
  });
}

if (require.main === module) {
  main().catch(e => { console.error('[fatal]', e); process.exit(1); });
}

module.exports = app;
