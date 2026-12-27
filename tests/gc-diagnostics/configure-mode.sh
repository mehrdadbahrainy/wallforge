#!/bin/bash
# Dedicated ephemeral diagnostic VM ONLY. No product file changes or external deployment.
set -euo pipefail
[[ $(id -u) == 0 && ${WALLFORGE_DISPOSABLE_VM:-} == 1 && $(hostname) == wf-native && ! -e /.dockerenv ]]
systemd-detect-virt >/dev/null
mode=$1
marker=/etc/systemd/system/wallforge-api.service.d/90-wf-gc-diagnostic.conf
[[ ! -e "$marker" ]]
case "$mode" in
 server) ;; # unchanged package default; restart both arms equally
 workstation) install -d -m 0755 /etc/systemd/system/wallforge-api.service.d
   printf '[Service]\nEnvironment=DOTNET_gcServer=0\n' > "$marker"
   chmod 0644 "$marker" ;;
 *) exit 2 ;;
esac
systemctl daemon-reload
systemctl restart wallforge-api
