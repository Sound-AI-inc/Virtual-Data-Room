# SoundAI — Secure Virtual Data Room (VDR)

Institutional-grade Virtual Data Room for SoundAI's confidential investor due-diligence process
(fundraising, M&A, PE/VC review). Built on the principle:

> **Deny by default → explicitly grant access → verify authorization server-side → log the action.**

## Branding

The UI uses the mark and wordmark embedded in **SoundAI Brand Asset Document v1.5**. The supplied PDF contains raster versions, which are served locally as PNGs. The sign-in screen uses the gradient lockup on Background Dark (`#1C1919`), the workspace uses the white lockup, and the favicon uses the white mark.

Signal Teal (`#A1E7EE`) identifies primary actions, and Signal Pink (`#FF3C82`) identifies errors and watermarks. DM Sans is served locally under its included Open Font License.

## Architecture

```
public/                 Self-contained SPA (no CDN — works fully offline/intranet)
server/
  index.js              Express entrypoint, security headers, CSRF, rate limiting, error handling
  config.js             All config from environment variables (secrets never in code)
  db/
    index.js            DB adapter: PostgreSQL (DATABASE_URL=postgres://…) or SQLite (dev)
    schema.sqlite.sql   SQLite DDL (auto-applied on boot)
    schema.postgres.sql PostgreSQL DDL (production)
    seed.js             First-deployment seeding (Super Admin + default folders + tags + settings)
  middleware/           auth.js (sessions, RBAC, forced password change), security.js (headers/CSRF/rate-limit)
  routes/               auth, users, folders, documents, permissions, audit, admin, dashboard
  services/
    crypto.js           scrypt password hashing, HMAC-signed tokens, password policy
    totp.js             RFC 6238 TOTP (2FA)
    storage.js          AES-256-GCM encrypted file storage + signed expiring URLs + AV scan hook
    authz.js            Permission engine (deny-by-default, folder/document/inheritance rules)
    watermark.js        PDF stamping (pdf-lib) + preview watermark config
    audit.js            Audit log + security events
    mailer.js           SMTP (SMTP_URL) or file outbox (dev)
scripts/e2e-test.sh     49-check end-to-end security test suite
docker-compose.yml      Production: PostgreSQL + app (secrets via env)
Dockerfile              Production image
```

- **Frontend:** single-page app (vanilla JS, hash-routed) served by the backend; PDF preview via locally-served pdf.js with per-page watermark overlay, zoom, page navigation and in-document search.
- **Backend:** Node.js + Express, API-first. All authorization decisions are server-side; the UI only mirrors them.
- **Database:** PostgreSQL in production (`DATABASE_URL`), SQLite for local dev. Same SQL via a thin adapter (`?` placeholders rewritten to `$n` for pg).
- **Storage:** files are **encrypted at rest (AES-256-GCM)** under random keys. The application stores them on disk outside the web root by default, or in PostgreSQL with `STORAGE_BACKEND=postgres`. Clients receive short-lived HMAC-signed URLs and the backend re-authorizes the session on each request.

## Quick start (local)

```bash
cp .env.example .env
# generate secrets:
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"  # -> SESSION_SECRET
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"  # -> FILE_ENCRYPTION_KEY
# set VDR_INITIAL_ADMIN_PASSWORD in .env to a strong one-time secret
npm install
npm start          # http://localhost:8443
```

Sign in as `soundai.inc@gmail.com`. Set `VDR_SUPER_ADMIN_PASSWORD` to manage the password through deployment settings and skip the first-login password change. Alternatively, `VDR_INITIAL_ADMIN_PASSWORD` bootstraps the account with a one-time password, which the admin changes on first sign-in.

Under **Investors → Invite investor**, choose **Email invitation link** to let the recipient choose their password, or **Temporary password to share** to create the account immediately. The admin can regenerate the password before creating the account and copy the sign-in details after creation. The recipient changes the temporary password at first sign-in.

Run the security test suite (starts from a fresh DB):

```bash
VDR_INITIAL_ADMIN_PASSWORD='...' bash scripts/e2e-test.sh   # 49 checks
```

## Vercel deployment

In **Project Settings → Environment Variables**, add these values to the Production or Preview environment used by the deployment.

| Variable | Value |
| --- | --- |
| `SESSION_SECRET` | A stable random secret of at least 32 characters |
| `FILE_ENCRYPTION_KEY` | A stable 32-byte key encoded as 64 hex characters. Keep the existing key for existing documents. |
| `VDR_INITIAL_ADMIN_PASSWORD` | Strong temporary password for a fresh database. Remove it after the admin completes the first password change. |
| `VDR_SUPER_ADMIN_PASSWORD` | Managed password for the built-in Super Admin. Takes precedence over the initial password. A changed value is applied on startup and invalidates the account’s existing sessions. |
| `BASE_URL` | The public HTTPS origin used in invitation and reset links, without a trailing slash |
| `DATABASE_URL` | Managed PostgreSQL connection URL with the provider's TLS settings and a role that can create the application tables |
| `DATABASE_SCHEMA` | Optional schema name. Set to `vdr` when sharing a Supabase project with another app. |
| `STORAGE_BACKEND` | `postgres`, to persist encrypted documents independently of any container |
| `SMTP_URL`, `MAIL_FROM` | SMTP connection URL and verified sender for invitations and password resets |
| `TRUST_PROXY` | `true` when requests reach the container through one trusted proxy hop that sets the forwarded client IP |

Generate each new cryptographic secret independently with `openssl rand -hex 32`. Put values in Vercel runtime environment variables. The container listens on the injected `PORT`, with `8443` as the fallback. Uploaded files are staged in the system temp directory. Keep Preview on a separate database when it uses a different URL or test data.

Vercel builds the shared static UI with Vite and serves the files directly. The Node function at `server/vercel.js` handles API requests and the PDF viewer dependencies. PostgreSQL file storage is the default for this function. Docker builds the same UI and starts Express as a standalone server.

In Supabase, use **Connect → Session pooler** to obtain the PostgreSQL connection URI for `DATABASE_URL`. Configure TLS as specified by the provider. The project HTTPS URL and publishable API key are for the HTTP API. The VDR connects to PostgreSQL using its server-side URI. When changing the schema of an existing VDR, migrate its data into the new schema before directing traffic to it.

Redeploy after saving runtime variables. Check that `GET /api/health` returns HTTP 200 and `"ok":true`, log in, then upload and download a disposable PDF. Set `MAX_UPLOAD_BYTES` below the deployment's request limit, allowing for multipart overhead. Confirm download size limits too before accepting real documents. PostgreSQL mode reads each stored file into memory and is intended for bounded document sizes. Back up the database and preserve the encryption key in the secret manager.

An HTTP 503 from `/api/health` indicates that the API could not start or that its database is unavailable. Look for a `[startup]` or `[health]` entry in the Vercel runtime logs for that request.

Transferring existing files requires a separate migration. The PostgreSQL backend can read older filesystem documents if their original volume is mounted at `STORAGE_DIR`. If the new host has no volume, migrate those files and verify them before switching traffic.

## Production deployment with Docker Compose

```bash
# 1. provision secrets in your secret manager and export them:
export SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
export FILE_ENCRYPTION_KEY=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
export VDR_INITIAL_ADMIN_PASSWORD='...one-time-secret...'
export POSTGRES_PASSWORD='...'
# Use the same database password, percent-encoded here if it contains URL delimiters.
export DATABASE_URL='postgres://vdr:...@db:5432/vdr'
export BASE_URL='https://vdr.soundai.example'
# 2. start postgres + app
docker compose up -d --build --wait
# 3. terminate TLS at nginx / Caddy in front of the app (see below); set TRUST_PROXY=true
```

nginx TLS termination example:

```nginx
server {
  listen 443 ssl http2; server_name vdr.soundai.example;
  ssl_certificate /etc/letsencrypt/live/vdr.soundai.example/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/vdr.soundai.example/privkey.pem;
  location / { proxy_pass http://127.0.0.1:8443; proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto https; }
}
```

Compose persists the database and the encrypted files in separate volumes. Back up both volumes and preserve the encryption key. Configure `SMTP_URL` to send invitations and reset links. To configure malware scanning, provide a scanner executable in the app container and set `AV_SCAN_COMMAND`.

## Roles

| Role | Capabilities |
|---|---|
| SUPER_ADMIN | Everything: users, folders, documents, permissions, audit, settings. Only SUPER_ADMIN can manage SUPER_ADMIN accounts. |
| ADMIN | Manage documents/folders, invite users, manage investor permissions, view audit logs. Cannot modify Super Admin. |
| INVESTOR | Only explicitly granted folders/documents; view/download per grant; cannot modify anything. |
| VIEWER | Read-only subset of investor access. |

## Security features

- **Auth:** scrypt password hashing (timing-safe verify), httpOnly + SameSite=Lax (+Secure in prod) session cookies, SHA-256-hashed session tokens in DB, idle (8h) + absolute (24h) session expiry with sliding renewal, logout, password reset via single-use expiring tokens, **optional TOTP 2FA** (Settings), forced password change on first login, generic error messages (no account enumeration).
- **Brute-force protection:** per-IP + per-email counters, lockout after 5 failures / 15 min window, 30 min lockout, all recorded as security events; global API rate limiter (429 + Retry-After).
- **CSRF:** double-submit cookie (`X-CSRF-Token` header required on all state-changing requests).
- **Headers:** CSP, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, HSTS in production.
- **Access control:** deny-by-default; folder-level and document-level grants (`view` / `download` / `full`); document grants override folder grants; folder grants inherit to subfolders only; **no cross-folder leakage**; access windows (start/expiry) with automatic suspension on expiry; every API route re-checks server-side.
- **Files:** extension + MIME allowlist, 100 MB limit, malware-scan hook (`AV_SCAN_COMMAND`), AES-256-GCM at rest, signed short-lived URLs, download/preview audited, PDF downloads server-side watermarked (`CONFIDENTIAL — SOUND AI` + investor name/email/timestamp, admin-configurable), previews watermarked in-browser.
- **Audit:** every security-relevant action logged with timestamp, user, action, target, IP, user-agent, result. Admins see all; investors see only their own.
- **Search & analytics:** global search over names/descriptions/tags/folders filtered by permissions; admin analytics (per-investor activity, top documents, folder activity, daily series) — never exposed to investors.

## Environment variables

See [`.env.example`](.env.example) for the full list and the deployment sections above for required settings.

## Default VDR structure

Seeded automatically: `01 — Corporate` … `10 — Other / Additional Due Diligence` with the subfolders from the specification (42 folders). Admins can create custom folders/subfolders at any time.

## Confidentiality commitments

- No passwords, API keys, DB credentials, or storage credentials in code, migrations, or git (`.env` is git-ignored; secrets come from env/deployment secrets).
- No confidential documents are exposed via public URLs; nothing is indexed publicly; documents are never sent to external AI services — the only processing is local (pdf.js rendering, pdf-lib stamping, optional local AV scan).

## API overview

All `/api/*` routes require a session; state-changing routes require the CSRF header.

```
POST /api/auth/login | /login/verify-2fa | /logout | /change-password | /forgot-password | /reset-password
GET|POST /api/auth/invite/:token[/accept]      POST /api/auth/2fa/setup|confirm|disable
GET  /api/auth/me | /api/auth/sessions
GET|POST /api/users  POST /api/users/invite  POST /api/users/:id/{suspend,reactivate,reset-access,resend-invitation}  PATCH|DELETE /api/users/:id
GET|POST /api/folders  PATCH|DELETE /api/folders/:id  GET /api/folders/tree  GET /api/folders/:id/access
GET /api/documents  POST /api/documents/upload  PATCH|DELETE /api/documents/:id  GET /api/documents/:id/versions
POST /api/documents/:id/preview-url | /download-url
GET  /api/documents/file/:doc/:ver/:mode?token=...   (signed, re-authorized, watermarked on download)
POST /api/permissions  DELETE /api/permissions/:id  GET /api/permissions/user/:id | /matrix
GET  /api/audit  GET /api/audit/security-events  GET /api/audit/analytics
GET  /api/admin/dashboard | /settings | /security   PUT /api/admin/settings/watermark
GET  /api/dashboard  GET /api/dashboard/search?q=
```
