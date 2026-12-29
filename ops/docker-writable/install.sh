#!/usr/bin/env bash
# Separate fresh-only Docker installer. Native installation guard is unchanged.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(uname -m) == x86_64 && $# == 0 && -f /.dockerenv ]] || { echo 'Requires fresh x86_64 Docker lab from host launcher'; exit 1; }
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(cat /proc/1/comm) == systemd ]] || { echo 'Requires Ubuntu 24.04 systemd PID1'; exit 1; }
[[ ! -e /opt/wallforge && ! -e /var/lib/wallforge-agent && ! -e /var/lib/wallforge ]] || { echo 'Refusing existing installation; create a fresh disposable lab'; exit 1; }
[[ -d /etc/wallforge && ! -L /etc/wallforge && $(stat -c '%u:%a' /etc/wallforge) == '0:755' ]]
marker=/etc/wallforge/docker-writable-lab
[[ -f $marker && ! -L $marker && $(stat -c '%u:%a' "$marker") == '0:444' ]]
[[ $(cat "$marker") == "wallforge-docker-writable-v1 $(hostname)" ]]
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
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates sudo ufw libpam0g libpam-modules libpam-runtime openssl libicu74 libssl3t64 zlib1g libgssapi-krb5-2 python3 python3-apt iproute2 dbus
visudo -cf sudoers-wallforge
groupadd --system --force wallforge-admin
groupadd --system --force wallforge-viewer
if ! id wallforge-api >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/wallforge --shell /usr/sbin/nologin wallforge-api
fi
[[ $(id -u wallforge-api) -gt 0 && $(id -u wallforge-api) -lt 1000 && $(id -gn wallforge-api) == wallforge-api ]] || { echo 'Conflicting service account'; exit 1; }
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
install -d -m 0755 /etc/systemd/system/wallforge-api.service.d
cat >/etc/systemd/system/wallforge-api.service.d/docker-lab.conf <<'UNIT'
[Service]
Environment=ASPNETCORE_URLS=https://0.0.0.0:5443
Environment=WALLFORGE_DOCKER_LAB_WRITABLE=1
UNIT
# These commands affect only the host-attested isolated container namespace.
# Do not alter host sysctls, security profiles, or Docker daemon settings.
test "$(cat /proc/1/comm)" = systemd
iptables -w 3 -S >/dev/null
ip6tables -w 3 -S >/dev/null
grep -qx 'IPV6=yes' /etc/default/ufw
test "$(ufw status)" = 'Status: inactive'
ufw allow 5443/tcp
systemctl daemon-reload
systemctl enable wallforge-boot-recovery.service
systemctl enable --now wallforge-agent.service wallforge-recovery.timer
for i in $(seq 1 30); do [[ -S /run/wallforge-agent/control.sock ]] && break; sleep 1; done
test -S /run/wallforge-agent/control.sock
systemctl enable --now wallforge-api.service
echo 'Isolated Docker lab installed; firewall remains inactive. Management TCP 5443 is pre-protected.'
