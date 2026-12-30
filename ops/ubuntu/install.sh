#!/usr/bin/env bash
set -euo pipefail
umask 077
# Phase names are fixed; never print BASH_COMMAND, environment variables, or repository credentials.
phase=preflight
phase_started=$SECONDS
heartbeat_pid=''
phase_start() {
  phase=$1
  phase_started=$SECONDS
  printf '[WallForge] START %s\n' "$phase"
}
phase_end() {
  printf '[WallForge] DONE %s (%ss)\n' "$phase" "$((SECONDS-phase_started))"
}
stop_heartbeat() {
  if [[ -n "$heartbeat_pid" ]]; then
    kill "$heartbeat_pid" 2>/dev/null || true
    wait "$heartbeat_pid" 2>/dev/null || true
    heartbeat_pid=''
  fi
}
installer_exit() {
  local rc=$?
  stop_heartbeat
  if (( rc != 0 )); then
    printf '[WallForge] FAILED %s (exit %s, %ss); inspect the preceding error. No generic rollback is implied.\n' "$phase" "$rc" "$((SECONDS-phase_started))" >&2
  fi
  return "$rc"
}
trap installer_exit EXIT
# A heartbeat only reports elapsed time, not the package command or source configuration.
# apt itself runs in the foreground with unchanged arguments and exit status.
with_heartbeat() {
  (
    sleep_pid=''
    trap '[[ -z "$sleep_pid" ]] || kill "$sleep_pid" 2>/dev/null || true; exit 0' TERM INT
    while :; do
      sleep 15 & sleep_pid=$!
      wait "$sleep_pid" || exit 0
      sleep_pid=''
      printf '[WallForge] Waiting for %s (%ss elapsed)\n' "$phase" "$((SECONDS-phase_started))"
    done
  ) & heartbeat_pid=$!
  local rc=0
  "$@" || rc=$?
  stop_heartbeat
  return "$rc"
}
phase_start preflight
[[ $(id -u) == 0 && $(uname -m) == x86_64 ]] || { echo 'Requires root on Ubuntu 22.04 or 24.04 LTS x86_64'; exit 1; }
. /etc/os-release
[[ ${ID:-} == ubuntu && $(cat /proc/1/comm) == systemd && ! -f /.dockerenv ]] || { echo 'Requires native Ubuntu 22.04 or 24.04 LTS with systemd'; exit 1; }
# Fixed native runtime dependency pairs; unsupported releases fail before any mutation.
api_unit=wallforge-api.service
case ${VERSION_ID:-} in
  22.04) runtime_packages=(libicu70 libssl3 util-linux); api_unit=wallforge-api-jammy.service ;;
  24.04) runtime_packages=(libicu74 libssl3t64) ;;
  *) echo 'Requires Ubuntu 22.04 or 24.04 LTS'; exit 1 ;;
esac
[[ $# == 0 ]] || { echo 'No arguments accepted'; exit 1; }
cd "$(dirname "$(realpath "$0")")"
test -f VERSION.txt
test -f SOURCE_COMMIT.txt
test -x api/WallForge.Api
test -f api/wwwroot/index.html
test -f wallforge-api.service
test -f "$api_unit"
test -f wallforge-pam-auth
test -f wallforge-agent.py
test -f wallforge-apt-transactions.py
test -f wallforge-package@.service
test -f wallforge-agent.service
test -f wallforge-install-package
test -f wallforge-install@.service
test -f wallforge-boot-policy
test -f wallforge-boot-policy@.service
test -f wallforge-recovery.service
test -f wallforge-recovery.timer
test -f wallforge-boot-recovery.service
# Jammy's systemd 249 needs privileged sandbox setup, but the fixed setpriv
# launcher must never run application code as root. Refuse untrusted hierarchy,
# conflicting identities or effective unit overrides; never overwrite these.
jammy_fail() { echo "Unsafe Jammy WallForge precondition: $1" >&2; exit 1; }
jammy_root_path() {
  local p=$1 kind=$2 owner group mode
  [[ ! -L "$p" ]] || jammy_fail "$p is a symlink"
  if [[ "$kind" == dir ]]; then [[ -d "$p" ]] || jammy_fail "$p is not a directory"
  else [[ -f "$p" && -x "$p" ]] || jammy_fail "$p is not an executable regular file"; fi
  read -r owner group mode <<< "$(stat -c '%u %g %a' -- "$p")"
  [[ "$owner" == 0 && "$group" == 0 && $((8#$mode & 022)) == 0 ]] || jammy_fail "$p is not root-controlled"
}
jammy_account() {
  local entry local_entry group local_group name ignored uid gid home shell comment
  entry=$(getent passwd wallforge-api) || jammy_fail 'missing service account'
  local_entry=$(getent -s files passwd wallforge-api) || jammy_fail 'service account is not local'
  group=$(getent group wallforge-api) || jammy_fail 'missing service group'
  local_group=$(getent -s files group wallforge-api) || jammy_fail 'service group is not local'
  [[ "$entry" == "$local_entry" && "$group" == "$local_group" ]] || jammy_fail 'conflicting NSS service identity'
  IFS=: read -r name ignored uid gid comment home shell <<< "$entry"
  [[ "$name" == wallforge-api && "$uid" -gt 0 && "$uid" -lt 1000 && "$gid" -gt 0 && "$home" == /var/lib/wallforge && "$shell" == /usr/sbin/nologin ]] || jammy_fail 'unexpected service identity'
  [[ $(id -gn wallforge-api) == wallforge-api && $(id -G wallforge-api) == "$gid" ]] || jammy_fail 'unexpected service supplementary groups'
}
jammy_state_path() {
  local p=$1 owner group mode
  [[ -d "$p" && ! -L "$p" ]] || jammy_fail "$p is not a real directory"
  read -r owner group mode <<< "$(stat -c '%u %g %a' -- "$p")"
  [[ "$owner" == "$(id -u wallforge-api)" && "$group" == "$(id -g wallforge-api)" && "$mode" == 700 ]] || jammy_fail "$p is not private service-owned state"
}
jammy_existing_state() {
  local p
  for p in /var/lib/wallforge /var/lib/wallforge/keys; do
    if [[ -e "$p" || -L "$p" ]]; then jammy_state_path "$p"; fi
  done
}
jammy_no_dropins() {
  local paths
  paths=$(systemctl show -p DropInPaths --value wallforge-api.service) || jammy_fail 'cannot inspect effective unit overrides'
  [[ -z "$paths" ]] || jammy_fail 'existing systemd unit overrides require administrator review'
}
if [[ "$VERSION_ID" == 22.04 ]]; then
  [[ $(systemctl --version | awk 'NR==1{print $2}') == 249 ]] || jammy_fail 'unqualified systemd version'
  for p in /usr /usr/bin /opt /var /var/lib; do jammy_root_path "$p" dir; done
  for p in /opt/wallforge /opt/wallforge/api; do
    if [[ -e "$p" || -L "$p" ]]; then jammy_root_path "$p" dir; fi
  done
  if getent passwd wallforge-api >/dev/null; then jammy_account; fi
  jammy_existing_state
  if [[ -e /etc/systemd/system/wallforge-api.service || -L /etc/systemd/system/wallforge-api.service ]]; then
    [[ -f /etc/systemd/system/wallforge-api.service && ! -L /etc/systemd/system/wallforge-api.service ]] || jammy_fail 'existing unit is not a regular file'
    read -r owner group mode <<< "$(stat -c '%u %g %a' /etc/systemd/system/wallforge-api.service)"
    [[ "$owner" == 0 && "$group" == 0 && $((8#$mode & 022)) == 0 ]] || jammy_fail 'existing unit is not root-controlled'
  fi
  jammy_no_dropins
fi
if [[ -d /var/lib/wallforge-agent ]]; then
  [[ ! -e /var/lib/wallforge-agent/package-active.json ]] || { echo "A reviewed package transaction is queued or running; inspect its status before upgrading." >&2; exit 1; }
  exec 9>/var/lib/wallforge-agent/package.lock
  if ! flock -xn 9; then
    echo "A package operation is running; retry after completion." >&2
    exit 1
  fi
  [[ ! -e /var/lib/wallforge-agent/package-active.json ]] || { echo 'A reviewed package transaction was queued; retry upgrade after it resolves.' >&2; exit 1; }
fi
phase_end
phase_start package-index
export DEBIAN_FRONTEND=noninteractive
with_heartbeat apt-get update -qq
phase_end
phase_start runtime-dependencies
with_heartbeat apt-get install -y --no-install-recommends ca-certificates sudo ufw libpam0g libpam-modules libpam-runtime openssl "${runtime_packages[@]}" zlib1g libgssapi-krb5-2 python3 python3-apt iproute2
phase_end
phase_start service-accounts
visudo -cf sudoers-wallforge
groupadd --system --force wallforge-admin
groupadd --system --force wallforge-viewer
if ! id wallforge-api >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/wallforge --shell /usr/sbin/nologin wallforge-api
fi
[[ $(id -u wallforge-api) -gt 0 && $(id -u wallforge-api) -lt 1000 && $(id -gn wallforge-api) == wallforge-api ]] || { echo 'Conflicting service account'; exit 1; }
if [[ "$VERSION_ID" == 22.04 ]]; then
  jammy_account
  jammy_root_path /usr/bin/setpriv file
  jammy_existing_state
fi
phase_end
phase_start safe-stop-and-recovery
## Refuse upgrade if a pending changeset has not been rolled back; leave current service running.
if [[ -e /var/lib/wallforge-agent/pending.json ]]; then
  echo "A firewall changeset is pending. Cancel or wait for rollback before upgrade." >&2
  exit 1
fi
systemctl stop wallforge-api.service 2>/dev/null || true
systemctl stop wallforge-recovery.timer wallforge-agent.service 2>/dev/null || true
# A request may have raced the first check. Recover with the installed agent before replacing it.
if [[ -e /var/lib/wallforge-agent/pending.json ]]; then
  if ! /usr/bin/python3 -I /usr/local/libexec/wallforge-agent.py --recover-now; then
    systemctl start wallforge-agent.service wallforge-recovery.timer wallforge-api.service || true
    echo 'Upgrade refused: rollback requires local recovery.' >&2
    exit 1
  fi
fi
if [[ "$VERSION_ID" == 22.04 ]]; then jammy_existing_state; fi
phase_end
phase_start install-files-and-units
install -d -o root -g root -m 0755 /opt/wallforge /opt/wallforge/api /usr/local/libexec
cp -a api/. /opt/wallforge/api/
chown -R root:root /opt/wallforge/api
chmod -R go-w /opt/wallforge/api
if [[ "$VERSION_ID" == 22.04 ]]; then
  jammy_root_path /opt/wallforge dir
  jammy_root_path /opt/wallforge/api dir
  jammy_root_path /opt/wallforge/api/WallForge.Api file
fi
install -o root -g root -m 0755 wallforge-pam-auth /usr/local/libexec/wallforge-pam-auth
install -o root -g root -m 0644 pam-wallforge /etc/pam.d/wallforge
install -o root -g root -m 0440 sudoers-wallforge /etc/sudoers.d/wallforge
visudo -c
if [[ "$VERSION_ID" == 22.04 ]]; then
  # Do not hand persistent state to the root-configured systemd setup.
  if [[ ! -e /var/lib/wallforge ]]; then
    install -d -o wallforge-api -g wallforge-api -m 0700 /var/lib/wallforge
  fi
  jammy_state_path /var/lib/wallforge
  # Create the nested key directory only as the service account, never by
  # following a service-writable path with root ownership-changing powers.
  if [[ ! -e /var/lib/wallforge/keys ]]; then
    /usr/bin/setpriv --reuid=wallforge-api --regid=wallforge-api --init-groups --inh-caps=-all --ambient-caps=-all /usr/bin/install -d -m 0700 /var/lib/wallforge/keys
  fi
  jammy_state_path /var/lib/wallforge/keys
else
  install -d -o wallforge-api -g wallforge-api -m 0700 /var/lib/wallforge /var/lib/wallforge/keys
fi
install -d -o root -g wallforge-api -m 0750 /opt/wallforge/tls
if [[ ! -e /opt/wallforge/tls/localhost.key && ! -e /opt/wallforge/tls/localhost.crt ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 90 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout /opt/wallforge/tls/localhost.key -out /opt/wallforge/tls/localhost.crt
fi
test -f /opt/wallforge/tls/localhost.key
test -f /opt/wallforge/tls/localhost.crt
chown root:wallforge-api /opt/wallforge/tls/localhost.key /opt/wallforge/tls/localhost.crt
chmod 0640 /opt/wallforge/tls/localhost.key
chmod 0644 /opt/wallforge/tls/localhost.crt
install -d -o root -g root -m 0700 /var/lib/wallforge-agent
install -o root -g root -m 0755 wallforge-agent.py /usr/local/libexec/wallforge-agent.py
install -o root -g root -m 0755 wallforge-apt-transactions.py /usr/local/libexec/wallforge-apt-transactions.py
install -o root -g root -m 0755 wallforge-install-package /usr/local/libexec/wallforge-install-package
install -o root -g root -m 0755 wallforge-boot-policy /usr/local/libexec/wallforge-boot-policy
for unit in wallforge-package@.service wallforge-boot-policy@.service wallforge-install@.service wallforge-agent.service wallforge-recovery.service wallforge-recovery.timer wallforge-boot-recovery.service; do
  install -o root -g root -m 0644 "$unit" "/etc/systemd/system/$unit"
done
install -o root -g root -m 0644 "$api_unit" /etc/systemd/system/wallforge-api.service
systemctl daemon-reload
if [[ "$VERSION_ID" == 22.04 ]]; then
  jammy_no_dropins
  [[ $(systemctl show -p FragmentPath --value wallforge-api.service) == /etc/systemd/system/wallforge-api.service ]] || jammy_fail 'unexpected effective unit fragment'
  cmp -s "$api_unit" /etc/systemd/system/wallforge-api.service || jammy_fail 'unit bytes differ'
fi
if [[ -e /proc/$$/fd/9 ]]; then flock -u 9; exec 9>&-; fi
phase_end
phase_start start-services
systemctl enable wallforge-boot-recovery.service
systemctl enable --now wallforge-agent.service wallforge-recovery.timer
for i in $(seq 1 30); do [[ -S /run/wallforge-agent/control.sock ]] && break; sleep 1; done
test -S /run/wallforge-agent/control.sock
systemctl enable --now wallforge-api.service
phase_end
phase_start final-verification
# No network traffic leaves loopback; certificate and embedded package identity must match.
# The existing signed package contains both metadata files; no runtime claim of publication.
if ! /usr/bin/python3 -I - <<'PYVERIFY'
import http.client, json, pathlib, re, ssl, subprocess, time
version = pathlib.Path('VERSION.txt').read_text().strip()
source = pathlib.Path('SOURCE_COMMIT.txt').read_text().strip()
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',version) or not re.fullmatch(r'[0-9a-f]{40}',source):
    raise SystemExit('Invalid embedded package identity')
context = ssl.create_default_context(cafile='/opt/wallforge/tls/localhost.crt')
deadline=time.monotonic()+35
while time.monotonic()<deadline:
    try:
        # systemctl is-active with several names succeeds if ANY is active; test each explicitly.
        if all(subprocess.run(['/usr/bin/systemctl','is-active','--quiet',u],timeout=2).returncode==0
               for u in ('wallforge-api.service','wallforge-agent.service','wallforge-recovery.timer')):
            conn=http.client.HTTPSConnection('127.0.0.1',5443,timeout=2,context=context)
            try:
                conn.request('GET','/api/health')
                response=conn.getresponse()
                raw=response.read(4097)
                data=json.loads(raw) if len(raw)<=4096 else None
                if response.status==200 and isinstance(data,dict) and data.get('status')=='ok' and data.get('version')==version and data.get('sourceCommit')==source:
                    print('Verified services and exact loopback HTTPS build identity.')
                    break
            finally:
                conn.close()
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired,http.client.HTTPException):
        pass
    time.sleep(1)
else:
    raise SystemExit('Final verification failed; inspect wallforge-api, wallforge-agent, wallforge-recovery.timer and /api/health.')
PYVERIFY
then
  echo 'WallForge files may already be installed; inspect service logs and local recovery state. Do not retry blindly.' >&2
  exit 1
fi
phase_end
echo 'WallForge listens only on https://127.0.0.1:5443. No firewall rules or login accounts were changed.'
echo 'Explicitly authorize an existing local non-system user in wallforge-admin or wallforge-viewer.'
