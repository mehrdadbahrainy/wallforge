"""Disposable native VM gate only. All formatting targets verified test-owned loop images."""
import errno, http.cookiejar, json, os, pathlib, pwd, re, secrets, signal, ssl, subprocess, tempfile, time, urllib.error, urllib.request
assert os.environ.get("WALLFORGE_DISPOSABLE_VM")=="1" and os.getuid()==0
assert pathlib.Path("/proc/1/comm").read_text().strip()=="systemd"
assert any(f'VERSION_ID="{x}"' in pathlib.Path("/etc/os-release").read_text().splitlines() for x in ("22.04","24.04"))
def run(*args, **kw): return subprocess.run(args,check=True,text=True,**kw)
def value(*args): return run(*args,stdout=subprocess.PIPE).stdout.strip()
def request(c,path,body=None,token=None):
    headers={"Content-Type":"application/json"} if body is not None else {}
    if token: headers["X-WallForge-CSRF"]=token
    req=urllib.request.Request("https://127.0.0.1:5443"+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
    try:
        with c.open(req,timeout=12) as r: return r.status,json.load(r)
    except urllib.error.HTTPError as e: return e.code,None
def client():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/opt/wallforge/tls/localhost.crt")),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def dev_id(path):
    dev=os.stat(path).st_rdev
    return f"{os.major(dev)}:{os.minor(dev)}"
def verify_usage(u,path):
    s=os.statvfs(path)
    assert u["totalBytes"]==s.f_blocks*s.f_frsize and u["freeBytes"]<=u["totalBytes"]
    assert u["usedBytes"]+u["freeBytes"]==u["totalBytes"] and u["availableBytes"]+u["reservedBytes"]==u["freeBytes"]
    if str(path)!="/":
        assert u["freeBytes"]==s.f_bfree*s.f_frsize and u["availableBytes"]==s.f_bavail*s.f_frsize
        assert u["totalInodes"]==s.f_files and u["freeInodes"]==s.f_ffree
ready=pathlib.Path("/run/wf-storage-fixture.ready")
done=pathlib.Path("/run/wf-storage-fixture.done")
assert not ready.exists() and not done.exists()
with tempfile.TemporaryDirectory(prefix="wf-storage-fixture-",dir="/mnt") as root:
    root=pathlib.Path(root); root.chmod(0o755)
    loops=[]; mounts=[]; users=[]; remote_process=None; remote_mount=None
    try:
        # A full filesystem, an unmounted raw device, inaccessible and hidden descendant.
        for i in range(4):
            image=root/f"disk{i}.img"
            with image.open("xb") as f: f.truncate(64*1024*1024)
            loop=value("losetup","--find","--show","--",str(image))
            assert re.fullmatch(r"/dev/loop[0-9]+",loop)
            loops.append(loop)
            assert pathlib.Path(value("losetup","--noheadings","--output","BACK-FILE",loop)).resolve()==image.resolve()
            if i!=1: run("mkfs.ext4","-q",loop)
        target=root/"data disk"; alias=root/"alias"; restricted=root/"private"; hidden=root/"cover"
        target.mkdir(); alias.mkdir(); restricted.mkdir(mode=0o700); hidden.mkdir()
        inaccessible=restricted/"mount"; inaccessible.mkdir()
        obscured=hidden/"mount"; obscured.mkdir()
        run("mount",loops[0],str(target)); mounts.append(target)
        assert os.stat(target).st_dev==os.stat(loops[0]).st_rdev
        # Bounded write only to a newly mounted, exact test-owned loop fixture. Fill to ENOSPC.
        try:
            with (target/"fill").open("xb",buffering=0) as f:
                for _ in range(65): f.write(b'\0'*(1024*1024))
                os.fsync(f.fileno())
        except OSError as e:
            assert e.errno==errno.ENOSPC,e
        assert os.statvfs(target).f_bavail==0,"fixture must actually be full"
        run("mount","--bind",str(target),str(alias)); mounts.append(alias)
        run("mount",loops[2],str(inaccessible)); mounts.append(inaccessible)
        run("mount",loops[3],str(obscured)); mounts.append(obscured)
        run("mount","-t","tmpfs","-o","size=4m","tmpfs",str(hidden)); mounts.append(hidden)
        (hidden/"mount").mkdir() # misleading existing path on the covering filesystem
        # True remote filesystem through this disposable guest's existing loopback SSH.
        # No SSH config/host keys or firewall modifications; one fixture account and key.
        remote_user="wf-store-remote"; remote_home=root/"remote-home"
        run("useradd","-m","-d",str(remote_home),"-s","/bin/bash",remote_user); users.append(remote_user)
        run("chpasswd",input=f"{remote_user}:{secrets.token_hex(24)}\n")
        remote_pw=pwd.getpwnam(remote_user); key=root/"remote-key"; known=root/"known-hosts"
        run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(key))
        ssh_dir=remote_home/".ssh";ssh_dir.mkdir(mode=0o700)
        auth=ssh_dir/"authorized_keys";auth.write_text((root/"remote-key.pub").read_text());auth.chmod(0o600)
        os.chown(ssh_dir,remote_pw.pw_uid,remote_pw.pw_gid);os.chown(auth,remote_pw.pw_uid,remote_pw.pw_gid)
        host_key=pathlib.Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
        known.write_text("127.0.0.1 "+host_key[0]+" "+host_key[1]+"\n")
        remote_mount=root/"remote-stalled";remote_mount.mkdir()
        remote_process=subprocess.Popen(["sshfs","-f","-o",f"IdentityFile={key},UserKnownHostsFile={known},StrictHostKeyChecking=yes,BatchMode=yes,ConnectTimeout=5,allow_other",f"{remote_user}@127.0.0.1:{remote_home}",str(remote_mount)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(50):
            if any(str(remote_mount) in line and " - fuse.sshfs " in line for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()): break
            assert remote_process.poll() is None,"loopback SSHFS mount failed"
            time.sleep(.2)
        else: raise AssertionError("loopback SSHFS mount did not appear")
        mounts.append(remote_mount)
        run("timeout","5s","stat","-f",str(remote_mount),stdout=subprocess.DEVNULL)
        run("systemctl","restart","wallforge-api")
        remote_process.send_signal(signal.SIGSTOP)
        for _ in range(30):
            if any(line.startswith("State:") and "\tT" in line for line in pathlib.Path(f"/proc/{remote_process.pid}/status").read_text().splitlines()): break
            time.sleep(.1)
        else:raise AssertionError("remote FUSE daemon was not suspended")

        for _ in range(30):
            try:
                if request(client(),"/api/health")[0]==200: break
            except (OSError,ValueError): pass
            time.sleep(1)
        else: raise AssertionError("API did not return after fixture mount namespace refresh")
        assert request(client(),"/api/host/storage")[0]==401
        before=pathlib.Path("/proc/1/mountinfo").read_text()
        assert str(obscured) in before,"hidden descendant should remain in kernel mount inventory"
        for role in ["admin","viewer"]:
            user=f"wf-store-{role}"
            run("useradd","-M","-s","/bin/bash","-G","wallforge-"+role,user); users.append(user)
            password=secrets.token_hex(24)
            run("chpasswd",input=f"{user}:{password}\n")
            c=client(); code,body=request(c,"/api/auth/csrf"); assert code==200
            assert request(c,"/api/auth/login",{"userName":user,"password":password},body["token"])[0]==200
            assert request(c,"/api/auth/me")[1]["role"]==role
            started=time.monotonic()
            code,body=request(c,"/api/host/storage"); assert time.monotonic()-started<7,"remote read exceeded bounded API time"; assert code==200 and body["scope"]=="native" and body["mountState"]=="observed" and body["deviceState"]=="observed",(code,body and (body["scope"],body["mountState"],body["deviceState"]))
            rows=body["filesystems"]; rootfs=[f for f in rows if any(m["path"]=="/" for m in f["mounts"])]
            assert len(rootfs)==1 and rootfs[0]["measurementState"]=="measured";verify_usage(rootfs[0]["usage"],"/")
            mounted=[f for f in rows if f["deviceId"]==dev_id(loops[0])]
            assert len(mounted)==1 and mounted[0]["measurementState"]=="measured" and {m["path"] for m in mounted[0]["mounts"]}=={str(target),str(alias)},mounted
            verify_usage(mounted[0]["usage"],target);assert mounted[0]["usage"]["availableBytes"]==0
            for i in (2,3):
                inaccessible_rows=[f for f in rows if f["deviceId"]==dev_id(loops[i])]
                assert len(inaccessible_rows)==1 and inaccessible_rows[0]["usage"] is None and inaccessible_rows[0]["measurementState"]!="measured",inaccessible_rows
            remote_rows=[f for f in rows if any(m["path"]==str(remote_mount) for m in f["mounts"])]
            assert len(remote_rows)==1 and remote_rows[0]["measurementState"]=="not-probed" and remote_rows[0]["usage"] is None and remote_rows[0]["source"] is None,remote_rows
            devices={d["deviceId"]:d for d in body["devices"]}
            assert devices[dev_id(loops[0])]["mountState"]=="direct"
            assert devices[dev_id(loops[1])]["mountState"]=="not-observed" and devices[dev_id(loops[1])]["sizeBytes"]==64*1024*1024
            assert request(c,"/api/host/storage?path=/etc/passwd")[0]==400
            print(f"PASS native storage {role}: root, full ext4, alias dedup, unmounted capacity only, inaccessible and hidden descendant rejected, stalled remote not probed, fixed GET",flush=True)
        assert before==pathlib.Path("/proc/1/mountinfo").read_text(),"read changed host mount topology"
        # Install-browser gate runs while the fixture exists; no API credentials passed between processes.
        ready.touch(exist_ok=False)
        for _ in range(180):
            if done.exists():break
            time.sleep(1)
        else:raise AssertionError("installed browser fixture hold timed out")
        assert before==pathlib.Path("/proc/1/mountinfo").read_text(),"browser changed host mount topology"
    finally:
        ready.unlink(missing_ok=True);done.unlink(missing_ok=True)
        if remote_process is not None and remote_process.poll() is None: remote_process.send_signal(signal.SIGCONT)
        if mounts: run("systemctl","stop","wallforge-api")
        for mount in reversed(mounts):
            if mount==remote_mount: run("umount","-l",str(mount))
            else: run("umount",str(mount))
        if remote_process is not None and remote_process.poll() is None:
            remote_process.terminate()
            try:remote_process.wait(timeout=5)
            except subprocess.TimeoutExpired:remote_process.kill();remote_process.wait(timeout=5)
        for user in users: run("userdel",user)
        for loop in reversed(loops): run("losetup","--detach",loop)
        if mounts: run("systemctl","start","wallforge-api")
