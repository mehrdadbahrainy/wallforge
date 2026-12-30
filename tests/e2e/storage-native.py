"""Disposable native VM gate only. All formatting targets verified test-owned loop images."""
import http.cookiejar, json, os, pathlib, re, secrets, ssl, subprocess, tempfile, time, urllib.error, urllib.request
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
    # Mounted fixture is idle. Root free bytes can change due normal journaling/HTTP activity.
    if path!="/":
        assert u["freeBytes"]==s.f_bfree*s.f_frsize and u["availableBytes"]==s.f_bavail*s.f_frsize
        assert u["totalInodes"]==s.f_files and u["freeInodes"]==s.f_ffree
with tempfile.TemporaryDirectory(prefix="wf-storage-fixture-",dir="/mnt") as root:
    root=pathlib.Path(root); root.chmod(0o755)
    loops=[]; mounts=[]; users=[]
    try:
        for i in range(2):
            image=root/f"disk{i}.img"
            with image.open("xb") as f: f.truncate(64*1024*1024)
            loop=value("losetup","--find","--show","--",str(image))
            assert re.fullmatch(r"/dev/loop[0-9]+",loop)
            loops.append(loop)
            assert pathlib.Path(value("losetup","--noheadings","--output","BACK-FILE",loop)).resolve()==image.resolve()
            if i==0: run("mkfs.ext4","-q",loop)
        target=root/"data disk"; alias=root/"alias"; target.mkdir(); alias.mkdir()
        run("mount",loops[0],str(target)); mounts.append(target)
        run("mount","--bind",str(target),str(alias)); mounts.append(alias)
        run("systemctl","restart","wallforge-api")
        for _ in range(30):
            try:
                if request(client(),"/api/health")[0]==200: break
            except (OSError,ValueError): pass
            time.sleep(1)
        else: raise AssertionError("API did not return after fixture mount namespace refresh")
        assert request(client(),"/api/host/storage")[0]==401
        before=pathlib.Path("/proc/1/mountinfo").read_text()
        for role in ["admin","viewer"]:
            user=f"wf-store-{role}"
            run("useradd","-M","-s","/bin/bash","-G","wallforge-"+role,user); users.append(user)
            password=secrets.token_hex(24)
            run("chpasswd",input=f"{user}:{password}\n")
            c=client(); code,body=request(c,"/api/auth/csrf"); assert code==200
            assert request(c,"/api/auth/login",{"userName":user,"password":password},body["token"])[0]==200
            assert request(c,"/api/auth/me")[1]["role"]==role
            code,body=request(c,"/api/host/storage"); assert code==200 and body["scope"]=="native" and body["mountState"]=="observed" and body["deviceState"]=="observed",(code,body and (body["scope"],body["mountState"],body["deviceState"]))
            rows=body["filesystems"]; rootfs=[f for f in rows if any(m["path"]=="/" for m in f["mounts"])]
            assert len(rootfs)==1 and rootfs[0]["measurementState"]=="measured";verify_usage(rootfs[0]["usage"],"/")
            mounted=[f for f in rows if f["deviceId"]==dev_id(loops[0])]
            assert len(mounted)==1 and mounted[0]["measurementState"]=="measured" and {m["path"] for m in mounted[0]["mounts"]}=={str(target),str(alias)},mounted
            verify_usage(mounted[0]["usage"],str(target))
            devices={d["deviceId"]:d for d in body["devices"]}
            assert devices[dev_id(loops[0])]["mountState"]=="direct"
            assert devices[dev_id(loops[1])]["mountState"]=="not-observed" and devices[dev_id(loops[1])]["sizeBytes"]==64*1024*1024
            assert request(c,"/api/host/storage?path=/etc/passwd")[0]==400
            print(f"PASS native storage {role}: root capacity, two test-owned devices, mounted alias dedup, unmounted capacity only, fixed GET",flush=True)
        assert before==pathlib.Path("/proc/1/mountinfo").read_text(),"read changed host mount topology"
    finally:
        # Keep the protected service out of the fixture namespace while removing only our mounts.
        if mounts: run("systemctl","stop","wallforge-api")
        for user in users: run("userdel",user)
        for mount in reversed(mounts): run("umount",str(mount))
        for loop in reversed(loops): run("losetup","--detach",loop)
        if mounts: run("systemctl","start","wallforge-api")
