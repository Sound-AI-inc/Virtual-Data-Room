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
// The VDR always runs behind a TLS-terminating reverse proxy (e2b preview,
// nginx/ALB in production). Trust it so req.secure / req.protocol reflect the
// original client-facing HTTPS scheme, which drives SameSite=None cookie attrs
// needed for cross-site iframe embedding.
app.set('trust proxy', true);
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

app.use(securityHeaders);
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(cookieParser());
app.use(apiLimiter);
app.use(loadSession);
app.use(csrfProtection);

// Health check (no auth)
app.get('/api/health', (req, res) => res.json({ ok: true, service: 'soundai-vdr', env: config.env, time: new Date().toISOString() }));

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

// Lazy DB initialization — runs on first request, also under Vercel serverless
// (where require.main !== module so main() never fires).
let dbReady = null;
function ensureDb() {
  if (!dbReady) {
    dbReady = (async () => {
      await db.init();
      await require('./db/seed').seed();
      console.log('[db] initialized');
    })();
  }
  return dbReady;
}

// Ensure DB is ready before any API route (health check excluded — no DB needed).
app.use('/api', async (req, res, next) => {
  if (req.path === '/api/health') return next();
  try {
    await ensureDb();
    next();
  } catch (e) {
    next(e);
  }
});

async function main() {
  await ensureDb();
  const port = config.port;
  if (config.isProd && !config.baseUrl.startsWith('https://')) {
    console.warn('[warn] NODE_ENV=production but BASE_URL is not HTTPS — the VDR requires HTTPS in production (terminate TLS at a reverse proxy).');
  }
  app.listen(port, config.host, () => {
    console.log(`[soundai-vdr] listening on ${config.isProd ? 'https' : 'http'}://${config.host}:${port} (env=${config.env})`);
  });
}

if (require.main === module) {
  main().catch(e => { console.error('[fatal]', e); process.exit(1); });
}

module.exports = app;
