#!/usr/bin/env python3
"""Disposable hosted VM diagnostic only. No production use or authentication policy changes."""
import ctypes, http.cookiejar, json, os, pathlib, pwd, re, resource, secrets, ssl, stat, struct, subprocess, sys, urllib.error, urllib.request

ACCOUNT = "wf-compat-probe"
SERVICE = "wallforge-api"
HELPER = "/usr/local/libexec/wallforge-pam-auth"
SCRIPT = "/usr/local/libexec/wf-systemd-nnp-diagnostic.py"
MARKER = "/tmp/wf-systemd-nnp-diagnostic-marker"
STATE = "/var/lib/wallforge"
OPTIONS = [
    "ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectKernelLogs=true",
    "ProtectControlGroups=true", "RestrictRealtime=true", "LockPersonality=true",
    "NoNewPrivileges=false", "PrivateTmp=true", "ProtectSystem=strict", "ProtectHome=true",
    "ReadWritePaths=/var/lib/wallforge", "UMask=0077", "LimitCORE=0",
    "WorkingDirectory=/opt/wallforge/api",
]
FIELDS = ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "Seccomp_filters", "Umask")
MOUNTS = ("/etc", "/usr", "/proc/sys", "/sys/fs/cgroup", "/var/lib/wallforge", "/home", "/tmp", "/var/tmp")

def run(argv, *, input=None, check=True, timeout=25):
    return subprocess.run(argv, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check, timeout=timeout)

def fields(pid):
    result = {}
    for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, val = line.partition(":")
        if key in FIELDS:
            result[key] = val.split()
    assert set(result) == set(FIELDS)
    return result

def mount_flags(pid):
    mounts = []
    for line in pathlib.Path(f"/proc/{pid}/mountinfo").read_text().splitlines():
        row = line.split()
        mounts.append((row[4], row[5].split(",")))
    result = {}
    for path in MOUNTS:
        candidates = [(mount, flags) for mount, flags in mounts if path == mount or path.startswith(mount.rstrip("/") + "/")]
        assert candidates
        _, flags = max(candidates, key=lambda x: len(x[0]))
        result[path] = "ro" if "ro" in flags else "rw" if "rw" in flags else "unknown"
    return result

def helper(password, *, sudo):
    u = ACCOUNT.encode()
    payload = struct.pack(">HH", len(u), len(password)) + u + password
    p = run((["/usr/bin/sudo", "-n"] if sudo else []) + [HELPER], input=payload, check=False)
    return {"code": p.returncode, "result": p.stdout.decode() if p.stdout in (b"1", b"0", b"?") else "other",
            "nnp_denial": b'no new privileges' in p.stderr.lower()}

def child():
    password = sys.stdin.buffer.read(1025)
    assert 0 < len(password) <= 1024
    out = {"fields": fields("self"), "mounts": mount_flags("self"),
           "private_tmp": not os.path.exists(MARKER),
           "identity_env": all(os.environ.get(k) == v for k, v in
             {"HOME": STATE, "USER": SERVICE, "LOGNAME": SERVICE, "SHELL": "/usr/sbin/nologin"}.items()),
           "securebits": ctypes.CDLL(None, use_errno=True).prctl(27, 0, 0, 0, 0),
           "core_limit_zero": resource.getrlimit(resource.RLIMIT_CORE) == (0, 0),
           "good": helper(password, sudo=True), "bad": helper(b"invalid-" + password, sudo=True),
           "status": helper(b"", sudo=True),
           "unapproved_sudo_denied": run(["/usr/bin/sudo", "-n", "/usr/bin/true"], check=False).returncode != 0}
    print(json.dumps(out, sort_keys=True))

def invoke(props, cmd, *, input=None):
    argv = ["/usr/bin/systemd-run", "--pipe", "--wait", "--quiet", "--collect"]
    for p in props:
        argv.extend(["--property", p])
    # Non-secret fixed environment; credentials only on stdin.
    for k,v in {"HOME": STATE, "USER": SERVICE, "LOGNAME": SERVICE, "SHELL": "/usr/sbin/nologin"}.items():
        argv.append("--setenv=" + k + "=" + v)
    return run(argv + cmd, input=input, timeout=60)

def identity(s, *, expected_inh=0):
    entry = pwd.getpwnam(SERVICE)
    assert all(int(x) == entry.pw_uid for x in s["Uid"])
    assert all(int(x) == entry.pw_gid for x in s["Gid"])
    assert int(s["CapInh"][0], 16) == expected_inh
    for k in ("CapPrm", "CapEff", "CapAmb"):
        assert int(s[k][0], 16) == 0
    assert s["Seccomp"] == ["2"] and int(s["Seccomp_filters"][0]) > 0
    assert s["Umask"] == ["0077"] and "0" not in s["Groups"]

def http_login(password):
    ctx = ssl.create_default_context(cafile="/opt/wallforge/tls/localhost.crt")
    client = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    base = "https://127.0.0.1:5443"
    with client.open(base + "/api/auth/csrf", timeout=5) as r:
        token = json.load(r)["token"]
    req = urllib.request.Request(base + "/api/auth/login", data=json.dumps({"userName": ACCOUNT, "password": password.decode()}).encode(),
      headers={"Content-Type":"application/json", "X-WallForge-CSRF":token, "Origin":base})
    try:
        with client.open(req, timeout=12) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code

def main():
    assert os.getuid() == 0 and pathlib.Path("/proc/1/comm").read_text().strip() == "systemd"
    assert not pathlib.Path("/.dockerenv").exists()
    version = dict(line.split("=", 1) for line in pathlib.Path("/etc/os-release").read_text().splitlines() if "=" in line)["VERSION_ID"].strip('"')
    assert version in ("22.04", "24.04") and version == sys.argv[1]
    print("distro", version, "systemd", run(["systemd", "--version"]).stdout.decode().splitlines()[0])
    for pkg in ("libpam0g", "sudo", "util-linux"):
        print(pkg, run(["dpkg-query", "-W", "-f=${Version}", pkg]).stdout.decode())
    assert pathlib.Path(HELPER).stat().st_uid == 0 and not pathlib.Path(HELPER).stat().st_mode & 0o022
    assert pathlib.Path("/usr/bin/setpriv").stat().st_uid == 0 and not pathlib.Path("/usr/bin/setpriv").stat().st_mode & 0o022
    assert pathlib.Path(SCRIPT).stat().st_uid == 0 and not pathlib.Path(SCRIPT).stat().st_mode & 0o022
    state_before = pathlib.Path(STATE).stat()
    assert state_before.st_uid == pwd.getpwnam(SERVICE).pw_uid and stat.S_IMODE(state_before.st_mode) == 0o700
    assert not pathlib.Path(MARKER).exists()
    pathlib.Path(MARKER).write_text("disposable namespace marker")
    run(["useradd", "-m", "-s", "/bin/bash", "-G", "wallforge-admin", ACCOUNT])
    password = secrets.token_hex(24).encode()
    run(["chpasswd"], input=ACCOUNT.encode() + b":" + password + b"\n")
    try:
        pid = int(run(["systemctl", "show", "-p", "MainPID", "--value", "wallforge-api"]).stdout)
        assert pid > 1
        orig = fields(pid)
        orig_m = mount_flags(pid)
        print("original_api", json.dumps({"fields":orig, "mounts":orig_m}, sort_keys=True), flush=True)
        identity(orig, expected_inh=(0x200100 if version == "24.04" else 0))
        if version == "24.04":
            # Existing Noble process has exactly two inherited bits from systemd setup,
            # not permitted/effective/ambient authority. Check bounded stock executable
            # xattrs for a corresponding inheritable-file capability, never execute them.
            scan = run(["/usr/sbin/getcap", "-r", "/usr", "/opt", "/var/lib/wallforge"], timeout=60)
            assert len(scan.stdout) <= 65536 and not scan.stderr
            rows = scan.stdout.decode().splitlines()
            assert len(rows) <= 512
            matching = []
            for row in rows:
                path, sep, caps = row.partition(" ")
                assert sep and path.startswith(("/usr/", "/opt/", "/var/lib/wallforge/"))
                found = False
                for names, flags in re.findall(r"([a-z0-9_,]+)=([eip]+)", caps):
                    found = True
                    if "i" in flags and set(names.split(",")) & {"cap_sys_admin", "cap_setpcap"}:
                        matching.append(path)
                assert found
            print("stock executable file capability inventory", json.dumps({"entries":len(rows), "matching_inheritable_paths":matching}, sort_keys=True))
            assert not matching, "matching file capability requires independent review"
        root_good = helper(password, sudo=False)
        root_bad = helper(b"invalid-" + password, sudo=False)
        root_status = helper(b"", sudo=False)
        assert root_good == {"code":0,"result":"1","nnp_denial":False}
        assert root_bad == {"code":0,"result":"0","nnp_denial":False}
        assert root_status == root_good
        print("root_helper", json.dumps({"good":root_good,"bad":root_bad,"status":root_status}, sort_keys=True))
        auth = http_login(password)
        print("original_api_login_http", auth)
        assert orig["NoNewPrivs"] == (["1"] if version == "22.04" else ["0"])
        assert auth == (401 if version == "22.04" else 200)
        unpriv = ["User=" + SERVICE, "Group=" + SERVICE, "NoNewPrivileges=false"]
        for key in ["LockPersonality", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "RestrictRealtime", "ProtectControlGroups", "PrivateTmp", "ProtectHome", "ProtectSystem"]:
            prop = next(x for x in OPTIONS if x.startswith(key + "="))
            p = invoke(unpriv + [prop], ["/usr/bin/cat", "/proc/self/status"])
            row = next(x for x in p.stdout.decode().splitlines() if x.startswith("NoNewPrivs:"))
            print("individual", key, row.split()[1])
            if version == "22.04" and key in ("LockPersonality", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "RestrictRealtime"):
                assert row.split()[1] == "1"
        normal = invoke(["User=" + SERVICE, "Group=" + SERVICE] + OPTIONS,
             ["/usr/bin/python3", "-I", SCRIPT, "--child"], input=password)
        normal_result = json.loads(normal.stdout)
        print("full_user_setup", json.dumps(normal_result, sort_keys=True))
        identity(normal_result["fields"], expected_inh=(0x200100 if version == "24.04" else 0))
        assert normal_result["fields"]["NoNewPrivs"] == orig["NoNewPrivs"]
        assert normal_result["fields"]["Groups"] == orig["Groups"]
        assert normal_result["mounts"] == orig_m and normal_result["private_tmp"]
        assert normal_result["core_limit_zero"] and normal_result["unapproved_sudo_denied"]
        assert normal_result["fields"]["Seccomp_filters"] == orig["Seccomp_filters"]
        if version == "22.04":
            assert all(normal_result[k]["nnp_denial"] and normal_result[k]["code"] != 0 for k in ("good", "bad", "status"))
        else:
            assert normal_result["good"] == root_good and normal_result["bad"] == root_bad and normal_result["status"] == root_status
        # This transient unit starts setup privileged, immediately drops to the
        # same service account via the fixed system binary before any test code.
        dropped = invoke(["User=root", "Group=root"] + OPTIONS,
           ["/usr/bin/setpriv", "--reuid="+SERVICE, "--regid="+SERVICE, "--init-groups",
            "--inh-caps=-all", "--ambient-caps=-all", "/usr/bin/python3", "-I", SCRIPT, "--child"], input=password)
        result = json.loads(dropped.stdout)
        print("full_root_setup_fixed_drop", json.dumps(result, sort_keys=True))
        identity(result["fields"])
        assert result["fields"]["Groups"] == orig["Groups"] and result["fields"]["CapBnd"] == orig["CapBnd"]
        assert result["fields"]["NoNewPrivs"] == ["0"]
        assert result["fields"]["Seccomp_filters"] == orig["Seccomp_filters"]
        assert result["securebits"] >= 0 and result["securebits"] & (1 | 4 | 16) == 0 and result["core_limit_zero"]
        assert result["mounts"] == orig_m and result["private_tmp"] and result["identity_env"]
        assert all(result["mounts"][x] == "ro" for x in ("/etc", "/usr", "/proc/sys", "/sys/fs/cgroup"))
        assert result["mounts"][STATE] == "rw"
        assert result["good"] == root_good and result["bad"] == root_bad and result["status"] == root_status
        assert result["unapproved_sudo_denied"]
        state_after = pathlib.Path(STATE).stat()
        assert (state_after.st_uid, state_after.st_gid, stat.S_IMODE(state_after.st_mode)) == (state_before.st_uid, state_before.st_gid, stat.S_IMODE(state_before.st_mode))
        print("PASS fixed privilege drop retains original sandbox, actual PAM and exact sudo scope")
    finally:
        run(["userdel", "-r", ACCOUNT], check=False)
        pathlib.Path(MARKER).unlink(missing_ok=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child()
    else:
        main()
