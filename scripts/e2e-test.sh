#!/usr/bin/env bash
# Full end-to-end functional + security test for the SoundAI VDR.
set -u
BASE="${BASE_URL:-http://localhost:8443}"
ADMIN_EMAIL="soundai.inc@gmail.com"
ADMIN_PW="${VDR_INITIAL_ADMIN_PASSWORD:?set VDR_INITIAL_ADMIN_PASSWORD}"
ADMIN_NEW_PW='N3wSecure!Passw0rd#2026'
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
export VDR_TEST_DIR="$test_dir"
JAR_A="$test_dir/admin.cookies"; JAR_I="$test_dir/investor.cookies"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL: $1"; }
csrf() { curl -fsS "$BASE/api/auth/csrf" | node -p 'JSON.parse(require("fs").readFileSync(0)).csrfToken'; }
jpost() { # jar path data  (always POST)
  curl -s -b "$1" -c "$1" -X POST "$BASE$2" -H 'Content-Type: application/json' -H "X-CSRF-Token: $(csrf)" -d "${3:-}"
}
jget() { curl -s -b "$1" -c "$1" "$BASE$2"; }
jreq() { local jar="$1" m="$2" p="$3" d="${4:-}"; curl -s -b "$jar" -c "$jar" -X "$m" "$BASE$p" -H 'Content-Type: application/json' -H "X-CSRF-Token: $(csrf "$jar")" ${d:+-d "$d"}; }
code() { curl -s -b "$1" -c "$1" -o /dev/null -w "%{http_code}" ${3:+-X "$3"} -H "Content-Type: application/json" -H "X-CSRF-Token: $(csrf)" ${4:+-d "$4"} "$BASE$2"; }

echo "== 1. Unauthenticated access =="
c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/users"); [ "$c" = 401 ] && ok "no session -> 401" || bad "no session -> $c"
c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/documents"); [ "$c" = 401 ] && ok "docs w/o session -> 401" || bad "docs -> $c"

echo "== 2. CSRF protection =="
curl -s -c "$JAR_A" "$BASE/api/health" >/dev/null
c=$(curl -s -b "$JAR_A" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"x\"}")
[ "$c" = 403 ] && ok "POST without CSRF -> 403" || bad "POST w/o CSRF -> $c"

echo "== 3. Login with wrong password =="
c=$(code "$JAR_A" /api/auth/login POST "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"wrong\"}")
[ "$c" = 401 ] && ok "wrong password -> 401 (generic)" || bad "wrong pw -> $c"
r=$(jpost "$JAR_A" /api/auth/login "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PW\"}")
echo "$r" | grep -q '"mustChangePassword":true' && ok "first login flags mustChangePassword" || bad "mustChangePassword flag missing: $r"

echo "== 4. Forced password change =="
c=$(code "$JAR_A" /api/users GET); [ "$c" = 403 ] && ok "admin blocked from /api/users until password change" || bad "expected 403, got $c"
r=$(jpost "$JAR_A" /api/auth/change-password "{\"currentPassword\":\"$ADMIN_PW\",\"newPassword\":\"$ADMIN_NEW_PW\"}")
echo "$r" | grep -q '"ok":true' && ok "password changed" || bad "change-password: $r"
r=$(jget "$JAR_A" /api/auth/me); echo "$r" | grep -q '"mustChangePassword":false' && ok "flag cleared" || bad "flag not cleared"
# old password must no longer work
c=$(code "$JAR_A" /api/auth/logout POST '{}'); 
JAR_A="$test_dir/admin-relogin.cookies"; curl -s -c "$JAR_A" "$BASE/api/health" >/dev/null
c=$(code "$JAR_A" /api/auth/login POST "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PW\"}")
[ "$c" = 401 ] && ok "old password rejected after change" || bad "old pw accepted -> $c"
r=$(jpost "$JAR_A" /api/auth/login "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_NEW_PW\"}")
echo "$r" | grep -q '"role":"SUPER_ADMIN"' && ok "re-login with new password as SUPER_ADMIN" || bad "relogin: $r"

echo "== 5. Invite investor =="
r=$(jpost "$JAR_A" /api/users/invite "{\"email\":\"investor@fundcap.com\",\"fullName\":\"Jane Investor\",\"organization\":\"FundCap Partners\",\"role\":\"INVESTOR\"}")
echo "$r" | grep -q '"ok":true' && ok "invitation sent" || bad "invite: $r"
INV_TOKEN=$(ls -t "${MAIL_OUTBOX_DIR:-storage/mail}"/*.txt | head -1 | xargs grep -o 'token=[^ ]*' | head -1 | cut -d= -f2)
[ -n "$INV_TOKEN" ] && ok "invite token delivered via outbox (dev mailer)" || bad "no invite token in outbox"
c=$(code "$JAR_A" /api/auth/invite/$INV_TOKEN/accept POST "{\"password\":\"Inv3stor!Pass2026\"}")
[ "$c" = 201 ] && ok "investor accepted invitation (201)" || bad "accept invite -> $c"

echo "== 6. Investor sees nothing by default (deny by default) =="
curl -s -c "$JAR_I" "$BASE/api/health" >/dev/null
r=$(jpost "$JAR_I" /api/auth/login "{\"email\":\"investor@fundcap.com\",\"password\":\"Inv3stor!Pass2026\"}")
echo "$r" | grep -q '"role":"INVESTOR"' && ok "investor login" || bad "investor login: $r"
r=$(jget "$JAR_I" /api/folders/tree); echo "$r" | grep -q '"folders":\[\]' && ok "investor sees zero folders" || bad "folder leak: $r"
r=$(jget "$JAR_I" /api/documents); echo "$r" | grep -q '"documents":\[\]' && ok "investor sees zero documents" || bad "doc leak: $r"
c=$(code "$JAR_I" /api/users GET); [ "$c" = 403 ] && ok "investor cannot list users" || bad "investor /api/users -> $c"
c=$(code "$JAR_I" /api/audit/security-events GET); [ "$c" = 403 ] && ok "investor cannot read security events" || bad "secev -> $c"
c=$(code "$JAR_I" /api/admin/dashboard GET); [ "$c" = 403 ] && ok "investor cannot read admin dashboard" || bad "admindash -> $c"

echo "== 7. Admin uploads a document =="
node -e "
const { PDFDocument, StandardFonts } = require('pdf-lib');
(async () => {
  const d = await PDFDocument.create();
  const p = d.addPage([595, 842]);
  const f = await d.embedFont(StandardFonts.Helvetica);
  p.drawText('SoundAI — Series A Financial Model (sample)', { x: 40, y: 800, size: 16, font: f });
  p.drawText('CONFIDENTIAL due-diligence material. Revenue, churn, burn.', { x: 40, y: 770, size: 11, font: f });
  require('fs').writeFileSync(process.env.VDR_TEST_DIR + '/sample.pdf', Buffer.from(await d.save()));
})();"
FOLDER_ID=$(jget "$JAR_A" /api/folders | python3 -c "import sys,json; d=json.load(sys.stdin); print([f['id'] for f in d['folders'] if f['name']=='Financial Model'][0])")
r=$(curl -s -b "$JAR_A" -c "$JAR_A" -X POST "$BASE/api/documents/upload" -H "X-CSRF-Token: $(csrf)" -F "file=@$test_dir/sample.pdf" -F "folderId=$FOLDER_ID" -F "name=Series A Financial Model.pdf" -F "description=Confidential financial model" -F "tags=financial,confidential")
echo "$r" | grep -q '"document"' && ok "document uploaded (v1)" || bad "upload: $r"
DOC_ID=$(echo "$r" | python3 -c "import sys,json; print(json.load(sys.stdin)['document']['id'])")

echo "== 8. Investor still cannot see it; grant folder access =="
r=$(jget "$JAR_I" "/api/documents"); echo "$r" | grep -q "\"id\":$DOC_ID" && bad "doc visible before grant!" || ok "doc hidden before grant"
INV_ID=$(jget "$JAR_A" /api/users | python3 -c "import sys,json; print([u['id'] for u in json.load(sys.stdin)['users'] if u['email']=='investor@fundcap.com'][0])")
r=$(jpost "$JAR_A" /api/permissions "{\"userId\":$INV_ID,\"folderId\":$FOLDER_ID,\"level\":\"download\"}")
echo "$r" | grep -q '"ok":true' && ok "folder-level 'download' grant" || bad "grant: $r"
r=$(jget "$JAR_I" /api/documents); echo "$r" | grep -q "\"id\":$DOC_ID" && ok "investor now sees the doc in granted folder" || bad "doc still hidden after grant: $r"

echo "== 9. Signed URL access control =="
r=$(jpost "$JAR_I" /api/documents/$DOC_ID/preview-url '{}')
URL=$(echo "$r" | python3 -c "import sys,json; print(json.load(sys.stdin)['url'])")
c=$(curl -s -b "$JAR_I" -o "$test_dir/preview.pdf" -w '%{http_code}' "$BASE$URL")
[ "$c" = 200 ] && head -c 4 "$test_dir/preview.pdf" | grep -q '%PDF' && ok "signed preview URL works (PDF served decrypted)" || bad "preview -> $c"
c=$(curl -s -b "$JAR_I" -o /dev/null -w '%{http_code}' "$BASE${URL%\?token=*}?token=tampered.token")
[ "$c" = 403 ] && ok "tampered token -> 403" || bad "tampered token -> $c"
c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE$URL")
[ "$c" = 401 ] && ok "signed URL without session -> 401" || bad "no-session signed URL -> $c"
# direct object reference: investor tries another doc id
curl -s -b "$JAR_A" -c "$JAR_A" -X POST "$BASE/api/documents/upload" -H "X-CSRF-Token: $(csrf)" -F "file=@$test_dir/sample.pdf" -F "folderId=$(jget "$JAR_A" /api/folders | python3 -c "import sys,json; d=json.load(sys.stdin); print([f['id'] for f in d['folders'] if f['name']=='Agreements'][0])")" -F "name=Secret Agreement.pdf" > "$test_dir/up2.json"
DOC2=$(python3 -c "import json,sys; print(json.load(sys.stdin)['document']['id'])" < "$test_dir/up2.json")
c=$(code "$JAR_I" /api/documents/$DOC2/preview-url POST '{}')
[ "$c" = 403 ] && ok "IDOR: investor cannot get URL for ungranted doc -> 403" || bad "IDOR preview-url -> $c"
r=$(jget "$JAR_I" /api/dashboard/search?q=Secret); echo "$r" | grep -q 'Secret Agreement' && bad "search leaks unauthorized doc!" || ok "search does not leak unauthorized docs"
r=$(jget "$JAR_I" /api/dashboard/search?q=Financial); echo "$r" | grep -q 'Financial Model' && ok "search returns authorized doc" || bad "search missing authorized doc"

echo "== 10. Versioning =="
curl -s -b "$JAR_A" -c "$JAR_A" -X POST "$BASE/api/documents/upload" -H "X-CSRF-Token: $(csrf)" -F "file=@$test_dir/sample.pdf" -F "folderId=$FOLDER_ID" -F "documentId=$DOC_ID" -F "name=Series A Financial Model.pdf" -F "note=v2 update" > "$test_dir/up3.json"
r=$(jget "$JAR_A" /api/documents/$DOC_ID/versions)
echo "$r" | python3 -c "import sys,json; v=json.load(sys.stdin)['versions']; assert len(v)==2 and v[0]['version_number']==2, v; print('ok')" >/dev/null && ok "v2 created, v1 retained" || bad "versions: $r"

echo "== 11. Watermarked download =="
r=$(jpost "$JAR_I" /api/documents/$DOC_ID/download-url '{}')
DURL=$(echo "$r" | python3 -c "import sys,json; print(json.load(sys.stdin)['url'])")
curl -s -b "$JAR_I" -o "$test_dir/dl.pdf" -w '%{http_code}' "$BASE$DURL" >/dev/null
[ "$(head -c 4 "$test_dir/dl.pdf")" = "%PDF" ] && ok "download returns PDF" || bad "download not a pdf"
node -e "
(async () => {
  const pdfjs = require('pdfjs-dist/legacy/build/pdf.min.js');
  const doc = await pdfjs.getDocument({ data: new Uint8Array(require('fs').readFileSync(process.env.VDR_TEST_DIR + '/dl.pdf')) }).promise;
  const page = await doc.getPage(1);
  const tc = await page.getTextContent();
  const text = tc.items.map(i => i.str).join(' ');
  if (/CONFIDENTIAL/.test(text) && /SOUND AI/.test(text) && /investor@fundcap\.com/.test(text)) { console.log('ok'); }
  else { console.error('watermark text missing: ' + text.slice(0,200)); process.exit(1); }
})().catch(e => { console.error(e.message); process.exit(1); });
" 2>/dev/null \
  && ok "downloaded PDF is watermarked (text + investor email)" || bad "watermark missing in PDF"

echo "== 12. Audit trail =="
r=$(jget "$JAR_A" "/api/audit?limit=500")
for ev in login_failed login document_uploaded permission_changed document_preview document_downloaded document_version_created invitation_accepted; do
  echo "$r" | grep -q "\"$ev\"" && ok "audit contains $ev" || bad "audit missing $ev"
done
r=$(jget "$JAR_I" "/api/audit?limit=50")
echo "$r" | grep -q 'investor@fundcap.com' && echo "$r" | grep -vq 'soundai.inc@gmail.com' && ok "investor sees only own activity" || bad "investor audit scope: $r"

echo "== 13. Suspension & access expiration =="
jpost "$JAR_A" /api/users/$INV_ID/suspend '{}' >/dev/null
JAR_I2="$test_dir/investor-suspended.cookies"; curl -s -c "$JAR_I2" "$BASE/api/health" >/dev/null
c=$(code "$JAR_I2" /api/auth/login POST "{\"email\":\"investor@fundcap.com\",\"password\":\"Inv3stor!Pass2026\"}")
[ "$c" = 403 ] && ok "suspended investor cannot log in -> 403" || bad "suspended login -> $c"
jpost "$JAR_A" /api/users/$INV_ID/reactivate '{}' >/dev/null
# set expiration in the past
jreq "$JAR_A" PATCH /api/users/$INV_ID '{"accessExpiresAt":"2020-01-01T00:00:00Z"}' >/dev/null
jpost "$JAR_A" /api/users/$INV_ID/reactivate '{}' >/dev/null
JAR_I3="$test_dir/investor-expired.cookies"; curl -s -c "$JAR_I3" "$BASE/api/health" >/dev/null
jpost "$JAR_I3" /api/auth/login "{\"email\":\"investor@fundcap.com\",\"password\":\"Inv3stor!Pass2026\"}" >/dev/null
c=$(code "$JAR_I3" /api/documents GET)
{ [ "$c" = 403 ] || [ "$c" = 401 ]; } && ok "expired access window blocks API (401/403)" || bad "expired access -> $c"
r=$(jget "$JAR_A" /api/users | python3 -c "import sys,json; print([u['status'] for u in json.load(sys.stdin)['users'] if u['email']=='investor@fundcap.com'][0])")
[ "$r" = "suspended" ] && ok "expired investor auto-suspended" || bad "auto-suspend status: $r"

echo "== 14. Security headers =="
h=$(curl -s -D - -o /dev/null "$BASE/api/health")
echo "$h" | grep -qi 'x-content-type-options: nosniff' && ok "nosniff header" || bad "nosniff missing"
echo "$h" | grep -qi 'content-security-policy' && ok "CSP header" || bad "CSP missing"
echo "$h" | grep -qi 'x-frame-options: DENY' && ok "X-Frame-Options DENY" || bad "XFO missing"

echo "== 15. File-type validation =="
echo 'MZfake' > "$test_dir/evil.exe"
c=$(curl -s -b "$JAR_A" -c "$JAR_A" -o "$test_dir/upbad.json" -w '%{http_code}' -X POST "$BASE/api/documents/upload" -H "X-CSRF-Token: $(csrf)" -F "file=@$test_dir/evil.exe" -F "folderId=$FOLDER_ID")
[ "$c" = 400 ] && ok ".exe upload rejected -> 400" || bad "exe upload -> $c: $(cat "$test_dir/upbad.json")"

echo "== 16. Brute-force lockout (run last; uses separate email) =="
for i in $(seq 1 6); do
  code "$JAR_A" /api/auth/login POST "{\"email\":\"ghost@nowhere.io\",\"password\":\"x$i\"}" >/dev/null
done
c=$(code "$JAR_A" /api/auth/login POST "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_NEW_PW\"}")
[ "$c" = 429 ] && ok "IP-level lockout after repeated failures -> 429" || bad "lockout -> $c"

echo
echo "==================================="
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
