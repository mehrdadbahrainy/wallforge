#!/usr/bin/env bash
# Isolated Ubuntu CI only. Never execute on a production server.
set -euo pipefail
umask 077

base="https://127.0.0.1:5443"
admin_jar="$(mktemp)"
viewer_jar="$(mktemp)"
rm -f "$admin_jar" "$viewer_jar"
password="$(openssl rand -hex 22)"
printf '%s:%s\n' wf-ci-admin "$password" | sudo chpasswd
printf '%s:%s\n' wf-ci-viewer "$password" | sudo chpasswd

openssl req -x509 -nodes -newkey rsa:2048 -days 1 -keyout /tmp/wallforge-ci.key \
  -out /tmp/wallforge-ci.crt -subj '/CN=localhost' >/dev/null 2>&1
# Public certificate only: the unprivileged expiry probe must be able to read it.
chmod 0644 /tmp/wallforge-ci.crt
openssl pkcs12 -export -out /tmp/wallforge-ci.pfx -inkey /tmp/wallforge-ci.key \
  -in /tmp/wallforge-ci.crt -passout pass:wallforge-ci >/dev/null 2>&1
sudo chown wallforge-api:wallforge-api /tmp/wallforge-ci.pfx
sudo chmod 0600 /tmp/wallforge-ci.pfx
sudo mkdir -p /tmp/wallforge-ci-keys
sudo chown wallforge-api:wallforge-api /tmp/wallforge-ci-keys
sudo chmod 0700 /tmp/wallforge-ci-keys

(
  cd /tmp/wallforge-api
  exec sudo -u wallforge-api env \
    ASPNETCORE_ENVIRONMENT=Production \
    ASPNETCORE_URLS=https://127.0.0.1:5443 \
    ASPNETCORE_Kestrel__Certificates__Default__Path=/tmp/wallforge-ci.pfx \
    ASPNETCORE_Kestrel__Certificates__Default__Password=wallforge-ci \
    WALLFORGE_KEYS_DIR=/tmp/wallforge-ci-keys \
    /usr/bin/dotnet /tmp/wallforge-api/WallForge.Api.dll
) >/tmp/wallforge-ci-api.log 2>&1 &
api_pid=$!
cleanup() {
  kill "$api_pid" 2>/dev/null || true
  rm -f "$admin_jar" "$viewer_jar" /tmp/wallforge-ci.key /tmp/wallforge-ci.crt
  if [[ -n "${old_cookie:-}" ]]; then rm -f "$old_cookie"; fi
  if sudo test -e /usr/local/libexec/wallforge-pam-auth.session-test-backup; then
    sudo mv /usr/local/libexec/wallforge-pam-auth.session-test-backup /usr/local/libexec/wallforge-pam-auth
  fi
  sudo rm -f /tmp/wallforge-ci.pfx
}
trap cleanup EXIT

healthy=0
for attempt in $(seq 1 40); do
  if curl --silent --insecure --fail "$base/api/health" | grep -q '"status":"ok"'; then
    healthy=1
    break
  fi
  sleep 1
done
if [ "$healthy" -ne 1 ]; then
  cat /tmp/wallforge-ci-api.log
  echo "API did not start over HTTPS" >&2
  exit 1
fi

http_code() {
  curl --silent --insecure --output /dev/null --write-out '%{http_code}' "$@"
}
csrf_token() {
  local jar="$1"
  curl --fail --silent --insecure -b "$jar" -c "$jar" "$base/api/auth/csrf" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])'
}

test "$(http_code "$base/api/host/firewall")" = "401"
test "$(http_code "$base/api/auth/csrf")" = "200"
test "$(http_code -X POST "$base/api/auth/login" -H 'Content-Type: application/json' \
  --data '{"userName":"wf-ci-admin","password":"wrong"}')" = "400"
test "$(http_code "$base/api/does-not-exist")" = "404"
echo "PASS unknown API routes return 404"
echo "PASS anonymous endpoints require session and CSRF"

csrf="$(csrf_token "$admin_jar")"
status="$(http_code -b "$admin_jar" -c "$admin_jar" \
  -X POST "$base/api/auth/login" -H 'Content-Type: application/json' \
  -H "X-WallForge-CSRF: $csrf" \
  --data "{\"userName\":\"wf-ci-admin\",\"password\":\"$password\"}")"
test "$status" = "200"
admin_me="$(curl -fsSk -b "$admin_jar" "$base/api/auth/me")"
echo "$admin_me" | grep -q '"role":"admin"'
admin_payload="$(python3 -c 'import json,sys; print(json.dumps({"instance":json.load(sys.stdin)["instance"]}))' <<<"$admin_me")"
test "$(http_code -b "$admin_jar" "$base/api/audit")" = "200"
test "$(http_code -b "$admin_jar" "$base/api/host/users")" = "200"
test "$(http_code -b "$admin_jar" "$base/api/host/firewall")" = "200"
test "$(http_code -b "$admin_jar" -X POST "$base/api/host/firewall")" = "405"
for endpoint in host/users host/firewall audit; do
  curl -fsSk -D - -o /dev/null -b "$admin_jar" "$base/api/$endpoint" | grep -iq '^cache-control: no-store'
done
test "$(http_code -b "$admin_jar" -X POST "$base/api/auth/logout" \
  -H "X-WallForge-CSRF: $csrf" -H 'Content-Type: application/json' --data "$admin_payload")" = "400"
echo "PASS sensitive responses are not cached and pre-login CSRF is rejected"
echo "PASS admin HTTPS authentication and read-only host views; mutations blocked"
# Genuine PAM session; passive GETs do not extend, CSRF POST does, old handle
# remains valid only until server-side revocation, with the original 8h cap.
admin_csrf_json="$(curl -fsSk -b "$admin_jar" -c "$admin_jar" "$base/api/auth/csrf")"
admin_live_csrf="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' <<<"$admin_csrf_json")"
python3 - "$admin_me" "$admin_csrf_json" <<'PYSESSION'
import json,sys
assert json.loads(sys.argv[1])['instance']==json.loads(sys.argv[2])['instance']
PYSESSION
old_cookie="$(mktemp)"
cp "$admin_jar" "$old_cookie"
test "$(http_code -b "$admin_jar" -X POST "$base/api/auth/renew" -H 'Content-Type: application/json' --data "$admin_payload")" = "400"
test "$(http_code -b "$admin_jar" -X POST "$base/api/auth/renew" -H "X-WallForge-CSRF: $admin_live_csrf" -H 'Origin: https://wrong.invalid' -H 'Content-Type: application/json' --data "$admin_payload")" = "400"
wrong_payload='{"instance":"00000000000000000000000000000000"}'
for action in renew logout; do
  test "$(http_code -b "$admin_jar" -X POST "$base/api/auth/$action" -H 'Content-Type: application/json' -H "X-WallForge-CSRF: $admin_live_csrf" --data "$wrong_payload")" = "401"
done
test "$(http_code -b "$admin_jar" "$base/api/auth/me")" = "200"
sleep 16
passive_me="$(curl -fsSk -b "$admin_jar" "$base/api/auth/me")"
renewed_me="$(curl -fsSk -b "$admin_jar" -c "$admin_jar" -X POST "$base/api/auth/renew" -H 'Content-Type: application/json' -H "X-WallForge-CSRF: $admin_live_csrf" --data "$admin_payload")"
other_me="$(curl -fsSk -b "$old_cookie" "$base/api/auth/me")"
python3 - "$admin_me" "$passive_me" "$renewed_me" "$other_me" <<'PYSESSION'
import json,sys,datetime
a,p,r,o=map(json.loads,sys.argv[1:])
assert a['expiresAtUtc']==p['expiresAtUtc']
assert r['expiresAtUtc']>p['expiresAtUtc'] and r['expiresAtUtc']==o['expiresAtUtc']
assert r['absoluteExpiresAtUtc']==a['absoluteExpiresAtUtc'] and r['instance']==a['instance']==o['instance']
dt=datetime.datetime.fromisoformat
assert (dt(a['absoluteExpiresAtUtc'])-dt(a['issuedAtUtc'])).total_seconds()==8*3600
PYSESSION
echo "PASS genuine PAM session idle renewal, CSRF, same-lease other tab and unchanged absolute cap"
# This CI runner is disposable. Simulate an unavailable fixed helper, never an
# account lock; restore its exact inode immediately and verify the same lease.
test ! -e /usr/local/libexec/wallforge-pam-auth.session-test-backup
sudo mv /usr/local/libexec/wallforge-pam-auth /usr/local/libexec/wallforge-pam-auth.session-test-backup
test "$(http_code -b "$admin_jar" "$base/api/auth/me")" = "503"
sudo mv /usr/local/libexec/wallforge-pam-auth.session-test-backup /usr/local/libexec/wallforge-pam-auth
restored_me="$(curl -fsSk -b "$old_cookie" "$base/api/auth/me")"
python3 - "$renewed_me" "$restored_me" <<'PYSESSION'
import json,sys
before,after=map(json.loads,sys.argv[1:])
assert before['instance']==after['instance'] and before['expiresAtUtc']==after['expiresAtUtc']
PYSESSION
echo "PASS genuine session survives unavailable status broker without granting access or sliding expiry"



sudo gpasswd -d wf-ci-admin wallforge-admin >/dev/null
test "$(http_code -b "$admin_jar" "$base/api/auth/me")" = "401"
sudo usermod -aG wallforge-admin wf-ci-admin
echo "PASS mid-session group revocation"
test "$(http_code -b "$old_cookie" "$base/api/auth/me")" = "401"
rm -f "$old_cookie"
login_admin() {
  local csrf status
  csrf="$(csrf_token "$admin_jar")" || return 1
  status="$(http_code -b "$admin_jar" -c "$admin_jar" -X POST "$base/api/auth/login" -H 'Content-Type: application/json' -H "X-WallForge-CSRF: $csrf" --data "{\"userName\":\"wf-ci-admin\",\"password\":\"$password\"}")"
  if [[ "$status" != 200 ]]; then echo "FAIL fresh admin login: $status (expected 200)" >&2; return 1; fi
}
login_admin
sudo usermod --lock wf-ci-admin
test "$(http_code -b "$admin_jar" "$base/api/auth/me")" = "401"
sudo usermod --unlock wf-ci-admin
test "$(http_code -b "$admin_jar" "$base/api/auth/me")" = "401"
echo "PASS active password lock revokes cookie permanently, unlock does not revive it"
login_admin || { echo "FAIL fresh login after password unlock" >&2; exit 1; }
sudo usermod --expiredate 1 wf-ci-admin
expired_status="$(http_code -b "$admin_jar" "$base/api/auth/me")"
sudo usermod --expiredate -1 wf-ci-admin
if [[ "$expired_status" != 401 ]]; then echo "FAIL expired-account status: $expired_status (expected 401)" >&2; exit 1; fi
restored_status="$(http_code -b "$admin_jar" "$base/api/auth/me")"
if [[ "$restored_status" != 401 ]]; then echo "FAIL restored-account old cookie: $restored_status (expected 401)" >&2; exit 1; fi
echo "PASS active account expiry revokes cookie permanently"


viewer_csrf="$(csrf_token "$viewer_jar")"
status="$(http_code -b "$viewer_jar" -c "$viewer_jar" \
  -X POST "$base/api/auth/login" -H 'Content-Type: application/json' \
  -H "X-WallForge-CSRF: $viewer_csrf" \
  --data "{\"userName\":\"wf-ci-viewer\",\"password\":\"$password\"}")"
test "$status" = "200"
test "$(http_code -b "$viewer_jar" "$base/api/audit")" = "403"
test "$(http_code -b "$viewer_jar" "$base/api/host/users")" = "200"
viewer_csrf="$(csrf_token "$viewer_jar")"
viewer_payload="$(curl -fsSk -b "$viewer_jar" "$base/api/auth/me" | python3 -c 'import json,sys; print(json.dumps({"instance":json.load(sys.stdin)["instance"]}))')"
test "$(http_code -b "$viewer_jar" -c "$viewer_jar" -X POST "$base/api/auth/logout" \
  -H "X-WallForge-CSRF: $viewer_csrf" -H 'Content-Type: application/json' --data "$viewer_payload")" = "204"
test "$(http_code -b "$viewer_jar" "$base/api/auth/me")" = "401"
echo "PASS viewer role, identity-bound CSRF refresh, and logout"


sudo -u wallforge-api /usr/bin/dotnet /tmp/wallforge-integration/WallForge.LinuxIntegration.dll \
  --session-expiry "$base" /tmp/wallforge-ci-keys /tmp/wallforge-ci.crt wf-ci-admin
sudo -u nobody /usr/bin/dotnet /tmp/wallforge-integration/WallForge.LinuxIntegration.dll --ufw-unavailable
