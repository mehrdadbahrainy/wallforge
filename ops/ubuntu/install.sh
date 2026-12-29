#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(uname -m) == x86_64 ]] || { echo 'Requires root on Ubuntu 22.04 or 24.04 LTS x86_64'; exit 1; }
. /etc/os-release
[[ ${ID:-} == ubuntu && $(cat /proc/1/comm) == systemd && ! -f /.dockerenv ]] || { echo 'Requires native Ubuntu 22.04 or 24.04 LTS with systemd'; exit 1; }
# Fixed native runtime dependency pairs; unsupported releases fail before any mutation.
case ${VERSION_ID:-} in
  22.04) runtime_packages=(libicu70 libssl3) ;;
  24.04) runtime_packages=(libicu74 libssl3t64) ;;
  *) echo 'Requires Ubuntu 22.04 or 24.04 LTS'; exit 1 ;;
esac
[[ $# == 0 ]] || { echo 'No arguments accepted'; exit 1; }
cd "$(dirname "$(realpath "$0")")"
test -x api/WallForge.Api
test -f api/wwwroot/index.html
test -f wallforge-api.service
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
if [[ -d /var/lib/wallforge-agent ]]; then
  [[ ! -e /var/lib/wallforge-agent/package-active.json ]] || { echo "A reviewed package transaction is queued or running; inspect its status before upgrading." >&2; exit 1; }
  exec 9>/var/lib/wallforge-agent/package.lock
  if ! flock -xn 9; then
    echo "A package operation is running; retry after completion." >&2
    exit 1
  fi
  [[ ! -e /var/lib/wallforge-agent/package-active.json ]] || { echo 'A reviewed package transaction was queued; retry upgrade after it resolves.' >&2; exit 1; }
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates sudo ufw libpam0g libpam-modules libpam-runtime openssl "${runtime_packages[@]}" zlib1g libgssapi-krb5-2 python3 python3-apt iproute2
visudo -cf sudoers-wallforge
groupadd --system --force wallforge-admin
groupadd --system --force wallforge-viewer
if ! id wallforge-api >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/wallforge --shell /usr/sbin/nologin wallforge-api
fi
[[ $(id -u wallforge-api) -gt 0 && $(id -u wallforge-api) -lt 1000 && $(id -gn wallforge-api) == wallforge-api ]] || { echo 'Conflicting service account'; exit 1; }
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
install -d -o root -g root -m 0755 /opt/wallforge /opt/wallforge/api /usr/local/libexec
cp -a api/. /opt/wallforge/api/
chown -R root:root /opt/wallforge/api
chmod -R go-w /opt/wallforge/api
install -o root -g root -m 0755 wallforge-pam-auth /usr/local/libexec/wallforge-pam-auth
install -o root -g root -m 0644 pam-wallforge /etc/pam.d/wallforge
install -o root -g root -m 0440 sudoers-wallforge /etc/sudoers.d/wallforge
visudo -c
install -d -o wallforge-api -g wallforge-api -m 0700 /var/lib/wallforge /var/lib/wallforge/keys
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
install -o root -g root -m 0644 wallforge-api.service /etc/systemd/system/wallforge-api.service
systemctl daemon-reload
if [[ -e /proc/$$/fd/9 ]]; then flock -u 9; exec 9>&-; fi
systemctl enable wallforge-boot-recovery.service
systemctl enable --now wallforge-agent.service wallforge-recovery.timer
for i in $(seq 1 30); do [[ -S /run/wallforge-agent/control.sock ]] && break; sleep 1; done
test -S /run/wallforge-agent/control.sock
systemctl enable --now wallforge-api.service
echo 'WallForge listens only on https://127.0.0.1:5443. No firewall rules or login accounts were changed.'
echo 'Explicitly authorize an existing local non-system user in wallforge-admin or wallforge-viewer.'
