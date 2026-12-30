#!/usr/bin/env bash
# Read-only CI proof that systemd sees its own cgroup v2 subtree, not the runner hierarchy.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$#" = 1
engine=$(docker version --format '{{.Server.Version}}')
api=$(docker version --format '{{.Server.APIVersion}}')
[[ "$api" =~ ^[0-9]+\.[0-9]+$ ]]
if [[ "$(printf '%s\n' 1.48 "$api" | sort -V | head -n1)" != 1.48 ]]; then
  echo "Docker Engine 28/API 1.48+ required for private writable cgroups; no unsafe fallback." >&2
  exit 1
fi
test "$(docker info --format '{{.CgroupVersion}}')" = 2
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
printf 'Docker Engine %s, API %s, cgroup v2\n' "$engine" "$api"
if [[ "$1" == --engine ]]; then exit 0; fi
name=$1
[[ "$name" == wf-systemd-lab-ci || "$name" =~ ^wf-writable-[a-f0-9]{10}$ ]]
docker inspect "$name" | python3 -c '
import json,sys
c=json.load(sys.stdin)[0]
h=c["HostConfig"]
name=sys.argv[1]
assert c["Name"]=="/"+name and c["State"]["Running"] and c["Config"]["Tty"] and "container=docker" in c["Config"]["Env"]
assert h["CgroupnsMode"]=="private" and not h["Privileged"] and not h["PidMode"] and not h["UsernsMode"] and not h["UTSMode"]
assert h.get("SecurityOpt")==["writable-cgroups=true"]
assert not any(h.get(k) for k in ("Binds","Mounts","VolumesFrom","Devices","DeviceRequests","CapDrop"))
caps=set(v.removeprefix("CAP_") for v in (h.get("CapAdd") or []))
assert caps==(set() if name=="wf-systemd-lab-ci" else {"NET_ADMIN"})
assert h["NetworkMode"]==("wf-systemd-lab-ci-net" if name=="wf-systemd-lab-ci" else name)
assert all(m["Type"]=="tmpfs" and m["Destination"] in ("/run","/run/lock") for m in c.get("Mounts",[]))
assert "/proc/sys" in h["ReadonlyPaths"] and "/proc/kcore" in h["MaskedPaths"]
assert not h["PublishAllPorts"]
assert h["PortBindings"]=={"5443/tcp":[{"HostIp":"127.0.0.1","HostPort":"16443" if name=="wf-systemd-lab-ci" else "5843"}]}
' "$name"
security=$(docker info --format '{{json .SecurityOptions}}')
grep -q '"name=seccomp,profile=builtin"' <<<"$security"
if grep -q '"name=apparmor"' <<<"$security"; then
  test "$(docker inspect --format '{{.AppArmorProfile}}' "$name")" = docker-default
fi
docker exec "$name" bash -ec '
test "$(cat /proc/1/comm)" = systemd
test "$(cat /proc/1/cgroup)" = 0::/init.scope
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
findmnt -rn -o VFS-OPTIONS --mountpoint /sys/fs/cgroup | grep -Eq "(^|,)rw(,|$)"
test -d /sys/fs/cgroup/init.scope
grep -Eq "^Seccomp:[[:space:]]+2$" /proc/1/status
cap=$(awk "/^CapEff:/{print \$2}" /proc/1/status); test -n "$cap"; test "$((16#$cap & (1<<21)))" = 0
test ! -S /var/run/docker.sock
'
pid=$(docker inspect --format '{{.State.Pid}}' "$name")
[[ "$pid" =~ ^[1-9][0-9]*$ ]]
host_namespace=$(sudo readlink /proc/self/ns/cgroup)
container_namespace=$(sudo readlink "/proc/$pid/ns/cgroup")
test "$host_namespace" != "$container_namespace"
test "$(docker exec "$name" readlink /proc/1/ns/cgroup)" = "$container_namespace"
host_cgroup=$(sudo cat "/proc/$pid/cgroup")
[[ "$host_cgroup" == 0::/*/init.scope ]]
relative=${host_cgroup#0::}
container_root=${relative%/init.scope}
actual=$(sudo realpath -e "/sys/fs/cgroup$container_root")
[[ "$actual" == /sys/fs/cgroup/* ]]
delegated_inode=$(sudo stat -Lc '%i' "$actual")
host_inode=$(stat -Lc '%i' /sys/fs/cgroup)
inside_inode=$(docker exec "$name" stat -Lc '%i' /sys/fs/cgroup)
test "$delegated_inode" = "$inside_inode"
test "$host_inode" != "$inside_inode"
printf 'PASS exact private cgroup v2 subtree: namespace and root inode match only delegated container subtree; default seccomp/LSM, no host binds, no SYS_ADMIN or additional unapproved capabilities.\n'
proof="$(dirname "$0")/assert-effective-unit-sandbox.sh"
test -f "$proof"
docker cp "$proof" "$name:/run/wf-ci-effective-sandbox.sh"
docker exec -e WALLFORGE_CI_SANDBOX_PROOF=1 "$name" bash /run/wf-ci-effective-sandbox.sh preflight
