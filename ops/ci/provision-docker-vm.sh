#!/usr/bin/env bash
# Sourced only by trusted GitHub-hosted CI; the disposable guest owns its stock Docker daemon.
# No host Docker daemon reconfiguration or host filesystem mounts.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
wf_vm=wf-docker-ci
wf_vm_created=0
wf_vm_root=/home/ubuntu/wf-ci
m() { sudo multipass exec "$wf_vm" -- "$@"; }
wf_vm_cleanup() {
  if [[ "$wf_vm_created" == 1 ]]; then
    local listing present
    listing=$(sudo multipass list --format json) || return 1
    present=$(python3 -c 'import json,sys; print("yes" if any(x["name"]=="wf-docker-ci" for x in json.load(sys.stdin)["list"]) else "no")' <<<"$listing") || return 1
    if [[ "$present" == yes ]]; then
      sudo multipass delete --purge "$wf_vm" || return 1
    fi
    listing=$(sudo multipass list --format json) || return 1
    python3 -c 'import json,sys; assert not any(x["name"]=="wf-docker-ci" for x in json.load(sys.stdin)["list"])' <<<"$listing" || return 1
    wf_vm_created=0
  fi
}
wf_vm_copy() {
  local src=$1 dest=$2 hash
  [[ "$dest" =~ ^[A-Za-z0-9._/-]+$ && "$dest" != /* && "$dest" != *..* ]]
  test -f "$src"
  hash=$(sha256sum "$src" | cut -d' ' -f1)
  m mkdir -p "$wf_vm_root/$(dirname "$dest")"
  sudo multipass transfer "$src" "$wf_vm:$wf_vm_root/$dest"
  test "$(m sha256sum "$wf_vm_root/$dest" | cut -d' ' -f1)" = "$hash"
}
wf_vm_kernel_diag() {
  if [[ "$wf_vm_created" == 1 ]]; then
    m sudo journalctl -k --no-pager -n 300 | grep -E 'apparmor="DENIED".*profile="docker-default"' | tail -n 30 || true
  fi
}
wf_vm_prepare() {
  bash ops/ci/install-multipass.sh
  sudo snap start multipass.multipassd
  local ready=0
  for i in $(seq 1 60); do
    if sudo test -s /var/snap/multipass/common/data/multipassd/multipass_root_cert.pem && sudo multipass list >/dev/null; then ready=1; break; fi
    sleep 5
  done
  test "$ready" = 1
  sudo multipass list --format json | python3 -c 'import json,sys; assert not any(x["name"]=="wf-docker-ci" for x in json.load(sys.stdin)["list"])'
  wf_vm_created=1
  sudo multipass launch 24.04 --name "$wf_vm" --cpus 2 --memory 3G --disk 12G
  m cloud-init status --wait
  m bash -ec '. /etc/os-release; test "$ID" = ubuntu; test "$VERSION_ID" = 24.04; test "$(uname -m)" = x86_64; test "$(cat /proc/1/comm)" = systemd; test ! -f /.dockerenv'
  m sudo apt-get update -qq
  # Signed stock Ubuntu repositories only. No external Docker repo or daemon configuration.
  m sudo apt-get install -y --no-install-recommends docker.io docker-buildx socat curl openssl python3
  m dpkg-query -W docker.io docker-buildx
  m sudo systemctl is-active docker.service
  m sudo docker version
  test -z "$(m sudo docker ps -aq)"
  wf_vm_copy ops/ci/assert-private-cgroup.sh ops/ci/assert-private-cgroup.sh
  wf_vm_copy ops/ci/assert-effective-unit-sandbox.sh ops/ci/assert-effective-unit-sandbox.sh
  m sudo env GITHUB_ACTIONS=true bash "$wf_vm_root/ops/ci/assert-private-cgroup.sh" --engine
}
