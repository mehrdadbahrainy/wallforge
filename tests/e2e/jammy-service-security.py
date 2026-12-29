#!/usr/bin/env python3
"""Hosted disposable Jammy VM assertion: actual installed API process, not configured User=."""
import json, os, pathlib, pwd, stat, subprocess, sys, tempfile

assert os.getuid() == 0
assert pathlib.Path("/proc/1/comm").read_text().strip() == "systemd" and not pathlib.Path("/.dockerenv").exists()
release = dict(line.split("=", 1) for line in pathlib.Path("/etc/os-release").read_text().splitlines() if "=" in line)
assert release["VERSION_ID"].strip('"') == "22.04"
assert sys.argv[1:] and len(sys.argv) == 2 and sys.argv[1] in ("fresh", "reinstall", "role-reinstall", "post-reboot", "package-worker", "strict-profile")

SERVICE = "wallforge-api"
STATE = pathlib.Path("/var/lib/wallforge")
FIELDS = ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "Seccomp_filters", "Umask")
PROPERTIES = (
    "User=wallforge-api", "Group=wallforge-api", "ProtectKernelTunables=true",
    "ProtectKernelModules=true", "ProtectKernelLogs=true", "ProtectControlGroups=true",
    "RestrictRealtime=true", "LockPersonality=true", "NoNewPrivileges=false",
    "PrivateTmp=true", "ProtectSystem=strict", "ProtectHome=true",
    "ReadWritePaths=/var/lib/wallforge", "UMask=0077", "LimitCORE=0",
    "WorkingDirectory=/opt/wallforge/api",
)
MOUNTS = ("/etc", "/usr", "/proc/sys", "/sys/fs/cgroup", "/var/lib/wallforge", "/home", "/tmp", "/var/tmp")

def run(args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20).stdout.strip()

def show(name):
    return run(["systemctl", "show", "-p", name, "--value", SERVICE + ".service"])

def parse(text):
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key in FIELDS:
            fields[key] = value.split()
    assert set(fields) == set(FIELDS)
    return fields

def mounts(pid):
    rows = []
    for line in pathlib.Path(f"/proc/{pid}/mountinfo").read_text().splitlines():
        row = line.split()
        rows.append((row[4], row[5].split(",")))
    values = {}
    for path in MOUNTS:
        candidates = [(mount, flags) for mount, flags in rows if path == mount or path.startswith(mount.rstrip("/") + "/")]
        assert candidates
        _, flags = max(candidates, key=lambda x: len(x[0]))
        values[path] = "ro" if "ro" in flags else "rw" if "rw" in flags else "unknown"
    return values

account = pwd.getpwnam(SERVICE)
assert 0 < account.pw_uid < 1000 and account.pw_gid > 0
assert show("User") == show("Group") == "root"  # systemd setup only
assert show("FragmentPath") == "/etc/systemd/system/wallforge-api.service" and not show("DropInPaths") and not show("StateDirectory")
assert show("ReadWritePaths") == str(STATE)
pid = int(show("MainPID"))
assert pid > 1
assert os.readlink(f"/proc/{pid}/exe") == "/opt/wallforge/api/WallForge.Api"
actual = parse(pathlib.Path(f"/proc/{pid}/status").read_text())
print("actual installed API process", sys.argv[1], json.dumps(actual, sort_keys=True), flush=True)
assert actual["Uid"] == [str(account.pw_uid)] * 4 and actual["Gid"] == [str(account.pw_gid)] * 4
assert actual["Groups"] == [str(account.pw_gid)]
assert all(int(actual[key][0], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"))
assert actual["NoNewPrivs"] == ["0"] and actual["Seccomp"] == ["2"] and actual["Umask"] == ["0077"]
assert int(actual["Seccomp_filters"][0]) >= 14
# Compare the actual full sandbox filter count/bounding set to the same
# unprivileged stock setup (which cannot use sudo on systemd 249).
cmd = ["systemd-run", "--pipe", "--wait", "--quiet", "--collect"]
for prop in PROPERTIES:
    cmd += ["--property", prop]
baseline = parse(run(cmd + ["/usr/bin/cat", "/proc/self/status"]))
assert baseline["NoNewPrivs"] == ["1"] and baseline["Seccomp"] == ["2"]
assert actual["CapBnd"] == baseline["CapBnd"] and actual["Seccomp_filters"] == baseline["Seccomp_filters"]
observed = mounts(pid)
assert all(observed[path] == "ro" for path in ("/etc", "/usr", "/proc/sys", "/sys/fs/cgroup", "/home"))
assert observed[str(STATE)] == "rw" and observed["/tmp"] == observed["/var/tmp"] == "rw"
with tempfile.NamedTemporaryFile(dir="/tmp") as marker:
    assert not pathlib.Path(f"/proc/{pid}/root{marker.name}").exists()
limits = pathlib.Path(f"/proc/{pid}/limits").read_text()
assert next(line for line in limits.splitlines() if line.startswith("Max core file size")).split()[4:6] == ["0", "0"]
env = pathlib.Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
for k, v in {"HOME": str(STATE), "USER": SERVICE, "LOGNAME": SERVICE, "SHELL": "/usr/sbin/nologin", "STATE_DIRECTORY": str(STATE),
             "WALLFORGE_KEYS_DIR": str(STATE / "keys"), "ASPNETCORE_URLS": "https://127.0.0.1:5443"}.items():
    assert [entry for entry in env if entry.startswith((k + "=").encode())] == [(k + "=" + v).encode()]
for path in (STATE, STATE / "keys"):
    meta = path.lstat()
    assert stat.S_ISDIR(meta.st_mode) and meta.st_uid == account.pw_uid and meta.st_gid == account.pw_gid and stat.S_IMODE(meta.st_mode) == 0o700
for path in ("/usr/bin/setpriv", "/usr/local/libexec/wallforge-pam-auth", "/opt/wallforge/api/WallForge.Api", "/etc/systemd/system/wallforge-api.service"):
    meta = pathlib.Path(path).lstat()
    assert stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_gid == 0 and not meta.st_mode & 0o022
# Fixed harmless command must remain outside the reviewed sudoers scope.
denied = subprocess.run(["/usr/bin/setpriv", "--reuid="+SERVICE, "--regid="+SERVICE, "--init-groups", "--inh-caps=-all",
                         "--ambient-caps=-all", "/usr/bin/sudo", "-n", "/usr/bin/true"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
assert denied.returncode != 0
assert int(show("MainPID")) == pid  # no restart while observing the actual process
print("PASS actual installed Jammy API fixed UID/GID drop, zero live capabilities, same sandbox filter count/bounding set, private state/mounts and denied unapproved sudo", sys.argv[1], json.dumps(observed, sort_keys=True))
