#!/usr/bin/env bash
# End-to-end security checks against a running VDR instance.
# Usage: BASE_URL=http://localhost:8443 VDR_INITIAL_ADMIN_PASSWORD='...' bash scripts/test-security.sh
set -u
BASE="${BASE_URL:-http://localhost:8443}"
ADMIN_PW="${VDR_INITIAL_ADMIN_PASSWORD:?set VDR_INITIAL_ADMIN_PASSWORD}"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }
csrf() { curl -fsS "$BASE/api/auth/csrf" | node -p 'JSON.parse(require("fs").readFileSync(0)).csrfToken'; }

# 0. health
curl -s "$BASE/api/health" | grep -q '"ok":true' && ok "health endpoint" || bad "health endpoint"

# 1. unauthenticated API access is denied
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/users")
[ "$code" = "401" ] && ok "unauthenticated /api/users -> 401" || bad "unauthenticated /api/users -> $code"

# 2. login without CSRF header is rejected
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -d '{"email":"soundai.inc@gmail.com","password":"'$ADMIN_PW'"}')
[ "$code" = "403" ] && ok "login without CSRF token -> 403" || bad "login without CSRF -> $code"

# 3. get CSRF cookie, then login with wrong password (should be 401, generic)
curl -s -c "$JAR" "$BASE/api/health" >/dev/null
code=$(curl -s -b "$JAR" -c "$JAR" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -H "X-CSRF-Token: $(csrf)" -d '{"email":"soundai.inc@gmail.com","password":"wrong-password"}')
[ "$code" = "401" ] && ok "wrong password -> 401" || bad "wrong password -> $code"

# 4. brute force: 6 bad attempts should trigger lockout (429)
for i in 1 2 3 4 5 6; do
  curl -s -b "$JAR" -c "$JAR" -o /dev/null -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -H "X-CSRF-Token: $(csrf)" -d '{"email":"soundai.inc@gmail.com","password":"nope"}'
done
code=$(curl -s -b "$JAR" -c "$JAR" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -H "X-CSRF-Token: $(csrf)" -d '{"email":"soundai.inc@gmail.com","password":"'$ADMIN_PW'"}')
[ "$code" = "429" ] && ok "brute-force lockout -> 429" || bad "lockout expected 429, got $code"

echo
echo "NOTE: account is now locked for the lockout window; wait or restart with fresh DB for further tests."
echo "Summary: $PASS passed, $FAIL failed"
[ "$FAIL" = "0" ]
