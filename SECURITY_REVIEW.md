# Security Review — SoundAI VDR

Review performed against the OWASP-style checklist required for this deliverable.
Each item lists the control, where it lives, and how it was verified (see `scripts/e2e-test.sh`, 49 automated checks, all passing).

## 1. Broken access control
- **Deny by default:** `services/authz.js` — no permission row ⇒ `none`. Verified: a freshly invited investor sees **zero** folders/documents and gets 403 on `/api/users`, `/api/audit/security-events`, `/api/admin/dashboard`.
- **No cross-folder leakage:** document access resolves document grant → ancestor folder grants only. A grant on `07 — Financial/Financial Model` does not expose `03 — Legal/Agreements` (verified by IDOR test).
- **Server-side enforcement on every route:** all document/file routes call `documentLevel()`/`folderLevel()` again, independent of the UI. Admin routes use `requireAdmin`/`requireSuperAdmin`; ADMIN cannot modify SUPER_ADMIN (`canManageTarget`).
- **Least privilege in audit:** investors only ever read their own audit rows.

## 2. Unauthorized document access / IDOR
- File bytes are only served at `/api/documents/file/:doc/:ver/:mode?token=…` where the token is an HMAC-signed, expiring grant **and** the live session is re-authorized (`grant.uid === req.user.id` + fresh permission check). Verified: tampered token → 403, no session → 401, ungranted document → 403, valid → 200.
- Storage paths are random SHA-256 keys outside the web root; the static file server only serves `public/`. Direct path probing is impossible.

## 3. Privilege escalation
- Role changes validated server-side; only SUPER_ADMIN can assign SUPER_ADMIN; ADMIN cannot touch SUPER_ADMIN accounts (`canManageTarget` on suspend/reset/remove/edit).
- Forced password change is enforced in middleware (`requireAuth`) for **all** API routes except the change/logout/me endpoints; verified admin is blocked until the password is changed.
- 2FA disable requires the current password.

## 4. Authentication vulnerabilities
- scrypt (N=16384) with per-password salt, `timingSafeEqual` verification; password policy (min 12, upper/lower/digit/symbol, no spaces).
- Sessions: 256-bit random tokens, only SHA-256 hashes stored, httpOnly + SameSite=Lax (+Secure in prod), idle 8 h / absolute 24 h expiry, sliding renewal, revoked on logout/password change/suspension/reset.
- Generic "Invalid email or password" (no enumeration); reset tokens are random, hashed at rest, single-use, 60 min TTL; invite tokens likewise (72 h).
- Brute force: per-IP **and** per-email counters, 5 attempts / 15 min → 30 min lockout, recorded as `security_events`; global API rate limiter returns 429 with `Retry-After`. Verified end-to-end.
- Optional TOTP 2FA (RFC 6238, ±1 window) with QR setup; login issues a 5-min HMAC-signed pre-2FA ticket.

## 5. Direct object reference vulnerabilities
- All object IDs are validated to exist and to be authorized **in the same request**; access-denied attempts are audit-logged (`access_denied`, `preview_denied`, `download_denied`).
- Signed file URLs bind document+version+user+mode+expiry in the HMAC payload; any mismatch → 403.

## 6. File upload vulnerabilities
- Extension allowlist (PDF, DOC/DOCX, XLS/XLSX, PPT/PPTX, CSV, TXT, images) + declared-MIME cross-check; `.exe` rejected (verified → 400).
- Size cap (default 100 MB, `MAX_UPLOAD_BYTES`) → 413.
- Files land in a temp dir outside the web root, are malware-scanned via the `AV_SCAN_COMMAND` integration point (rejection → 422 + audit), then AES-256-GCM encrypted into random-key storage; temp file deleted. Checksum (SHA-256) recorded per version.
- Filenames are never used as storage paths; downloads set a sanitized `Content-Disposition`.

## 7. Session security
- Covered in §4. Session rows carry IP + user-agent; expired sessions are deleted and logged (`session_expired`). Expired **access windows** auto-suspend the investor and kill their sessions (verified).

## 8. Audit-log integrity
- Append-only from the application (no update/delete routes exist for `audit_logs`); every auth, permission, document, and admin action writes a row with timestamp, user, action, target, IP, user-agent, result. Security events (failed logins, lockouts, CSRF blocks, rate limits, invalid tokens, auto-suspensions) go to a separate table visible to admins.
- Note for production hardening: put the DB on an append-only/WORM-capable store or ship logs to a remote SIEM for tamper evidence beyond DB-level integrity.

## 9. Transport & headers
- HTTPS required in production (`BASE_URL` must be https, HSTS sent when `NODE_ENV=production`, Secure cookies); TLS terminated at reverse proxy with `TRUST_PROXY=true` for correct client IPs in logs.
- CSP (`default-src 'self'`, no inline scripts), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` — verified present.
- CSRF: double-submit cookie + header on all non-GET requests (verified → 403 without it).

## 10. Other
- Input validation on every endpoint (email, role, permission level, IDs, string lengths); JSON body limit 1 MB; errors never leak internals in production; Express async errors are routed to the central error handler (process cannot be crashed by a request).
- Watermarking: PDF downloads stamped server-side with `CONFIDENTIAL — SOUND AI` + investor name/email/timestamp (verified by text extraction); browser previews carry a per-page overlay; config is admin-controlled in Settings.
- Confidentiality: no secrets in code/git (`.env` ignored, `.env.example` only), no public document URLs, no search-engine indexing (robots not needed — everything behind auth), no external AI processing of VDR content.

## Residual risks / recommendations before go-live
1. Enable `AV_SCAN_COMMAND` (e.g. ClamAV) — currently a no-op hook unless configured.
2. Ship audit/security logs to a remote, append-only SIEM.
3. Put PostgreSQL on a private network with least-privilege credentials; enable pg audit extension.
4. Add a WAF/rate-limit at the edge (nginx/Cloudflare) in front of TLS termination.
5. Consider per-document NDA click-through and download-only (no preview) for `restricted` tags.
6. Run `scripts/e2e-test.sh` in CI on every deployment from a fresh DB.
