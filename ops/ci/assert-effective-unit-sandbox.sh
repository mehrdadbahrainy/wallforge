#!/usr/bin/env bash
# Executed only in the CI-created Docker lab; prove actual mount protections.
set -euo pipefail
test "${WALLFORGE_CI_SANDBOX_PROOF:-}" = 1
test "$(id -u)" = 0
test -f /.dockerenv
test "$(cat /proc/1/comm)" = systemd
test "$(cat /proc/1/cgroup)" = 0::/init.scope
mode=${1:-}
test "$#" = 1
manager_ns=$(readlink /proc/1/ns/mnt)
[[ "$manager_ns" =~ ^mnt:\[[0-9]+\]$ ]]
if [[ "$mode" == preflight ]]; then
  tmp_marker=$(mktemp /tmp/wf-ci-effective.XXXXXX)
  home_marker=$(mktemp /home/wf-ci-effective.XXXXXX)
  trap 'rm -f -- "$tmp_marker" "$home_marker"' EXIT
  for role in root nobody; do
    expected_uid=0
    if [[ "$role" == nobody ]]; then expected_uid=$(id -u nobody); fi
    systemd-run --quiet --wait --pipe --collect --unit="wf-ci-effective-$role" \
      --property="User=$role" --property=NoNewPrivileges=true \
      --property=ProtectSystem=strict --property=ProtectHome=true \
      --property=PrivateTmp=true --property=ProtectControlGroups=true \
      --property=ProtectKernelTunables=true --property=ProtectKernelModules=true \
      --property=ProtectKernelLogs=true --property=LockPersonality=true \
      /usr/bin/bash -ec '
        test "$(id -u)" = "$1"
        unit_ns=$(readlink /proc/self/ns/mnt)
        test -n "$unit_ns" && test "$unit_ns" != "$2"
        test ! -e "$3" && test ! -e "$4"
        grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/self/status
        for path in /usr /etc /sys/fs/cgroup /proc/sys; do
          findmnt -rn -o VFS-OPTIONS --target "$path" | grep -Eq "(^|,)ro(,|$)"
        done
        printf "PASS effective sandbox for uid %s: separate mount namespace, hidden home/tmp, NNP and readonly protected paths.\n" "$1"
      ' _ "$expected_uid" "$manager_ns" "$tmp_marker" "$home_marker"
  done
  echo 'PASS actual systemd effective service boundaries before application installation'
elif [[ "$mode" == installed ]]; then
  for service in wallforge-api.service wallforge-agent.service; do
    pid=$(systemctl show -p MainPID --value "$service")
    [[ "$pid" =~ ^[1-9][0-9]*$ ]]
    systemctl is-active --quiet "$service"
    unit_ns=$(readlink "/proc/$pid/ns/mnt")
    [[ "$unit_ns" =~ ^mnt:\[[0-9]+\]$ ]]
    test "$unit_ns" != "$manager_ns"
    python3 - "$pid" "$service" <<'PYPROOF'
import pathlib, pwd, re, sys
pid, service=sys.argv[1:]
status=pathlib.Path(f"/proc/{pid}/status").read_text()
uid=[int(i) for i in re.search(r"^Uid:\s+(.*)$",status,re.M).group(1).split()]
expected=pwd.getpwnam("wallforge-api").pw_uid if service=="wallforge-api.service" else 0
assert all(x==expected for x in uid),(service,"unexpected effective UID")
if service=="wallforge-agent.service":
    assert re.search(r"^NoNewPrivs:\s+1$",status,re.M), "agent NNP absent"
mounts=[]
for line in pathlib.Path(f"/proc/{pid}/mountinfo").read_text().splitlines():
    p=line.split(" ")
    mounts.append((p[4],p[5].split(",")))
def flags(path):
    hits=[(m,f) for m,f in mounts if m=="/" or path==m or path.startswith(m+"/")]
    longest=max(len(m) for m,f in hits)
    selected=[set(f) for m,f in hits if len(m)==longest]
    return set.intersection(*selected)
for path in ("/usr","/sys/fs/cgroup"):
    assert "ro" in flags(path),(service,path,"effective readonly missing")
assert any(m=="/home" and "ro" in f for m,f in mounts),(service,"effective ProtectHome mount absent")
print(f"PASS {service}: actual service identity, mount namespace and readonly protected paths")
PYPROOF
  done
  echo 'PASS actual installed service isolation before application acceptance'
else
  exit 2
fi
