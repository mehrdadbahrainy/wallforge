#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(uname -m) == x86_64 ]] || { echo 'Requires root on Ubuntu 24.04 x86_64'; exit 1; }
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(cat /proc/1/comm) == systemd && ! -f /.dockerenv ]] || { echo 'Requires native Ubuntu 24.04 with systemd'; exit 1; }
[[ $# == 0 ]] || { echo 'No arguments accepted'; exit 1; }
cd "$(dirname "$(realpath "$0")")"
test -x api/WallForge.Api
test -f api/wwwroot/index.html
test -f wallforge-api.service
test -f wallforge-pam-auth
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates sudo ufw libpam0g libpam-modules libpam-runtime openssl libicu74 libssl3t64 zlib1g libgssapi-krb5-2
visudo -cf sudoers-wallforge
groupadd --system --force wallforge-admin
groupadd --system --force wallforge-viewer
if ! id wallforge-api >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/wallforge --shell /usr/sbin/nologin wallforge-api
fi
[[ $(id -u wallforge-api) -gt 0 && $(id -u wallforge-api) -lt 1000 && $(id -gn wallforge-api) == wallforge-api ]] || { echo 'Conflicting service account'; exit 1; }
systemctl stop wallforge-api.service 2>/dev/null || true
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
install -o root -g root -m 0644 wallforge-api.service /etc/systemd/system/wallforge-api.service
systemctl daemon-reload
systemctl enable --now wallforge-api.service
echo 'WallForge listens only on https://127.0.0.1:5443. No firewall rules or login accounts were changed.'
echo 'Explicitly authorize an existing local non-system user in wallforge-admin or wallforge-viewer.'
