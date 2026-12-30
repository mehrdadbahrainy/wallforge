"""Real APT timeout against a test-owned loopback stall; no host APT sources are edited."""
import http.server, os, pathlib, subprocess, tempfile, threading, time
assert os.environ.get("WALLFORGE_DISPOSABLE_VM")=="1" and os.getuid()==0
assert pathlib.Path("/proc/1/comm").read_text().strip()=="systemd"
assert any(f'VERSION_ID="{x}"' in pathlib.Path("/etc/os-release").read_text().splitlines() for x in ("22.04","24.04"))
received=threading.Event()
class Stall(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        received.set()
        time.sleep(8)
    def log_message(self,*args): pass
with http.server.ThreadingHTTPServer(("127.0.0.1",0),Stall) as server,tempfile.TemporaryDirectory(prefix="wf-apt-stall-") as root:
    server.daemon_threads=True
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    p=pathlib.Path(root);p.chmod(0o755)
    (p/"sources.d").mkdir(); (p/"lists").mkdir()
    (p/"sources.list").write_text(f"deb http://127.0.0.1:{server.server_port}/ test main\n")
    conf=p/"apt.conf"
    conf.write_text(f'''Dir::Etc::sourcelist "{p}/sources.list";
Dir::Etc::sourceparts "{p}/sources.d";
Dir::State::lists "{p}/lists";
Acquire::Retries "0";
Acquire::http::Timeout "2";
Acquire::http::Proxy "DIRECT";
APT::Update::Error-Mode "any";
APT::Get::List-Cleanup "false";
''')
    env=dict(os.environ,APT_CONFIG=str(conf))
    dump=subprocess.run(["apt-config","dump"],env=env,capture_output=True,text=True,check=True,timeout=5).stdout
    for line in (f'Dir::Etc::sourcelist "{p}/sources.list";',f'Dir::Etc::sourceparts "{p}/sources.d";',f'Dir::State::lists "{p}/lists";'):
        assert line in dump,"isolated APT path override not active"
    before=subprocess.run(["systemctl","is-active","wallforge-api","wallforge-agent","wallforge-recovery.timer"],capture_output=True,check=True).stdout
    started=time.monotonic()
    proc=subprocess.run(["bash","/tmp/wf-candidate/install-ubuntu.sh"],env=env,capture_output=True,text=True,timeout=35)
    assert proc.returncode!=0 and "[WallForge] FAILED package-index" in proc.stderr and "[WallForge] START runtime-dependencies" not in proc.stdout,(proc.returncode,proc.stdout,proc.stderr)
    assert received.is_set() and 2 <= time.monotonic()-started < 35 and "127.0.0.1" in proc.stderr,proc.stderr
    after=subprocess.run(["systemctl","is-active","wallforge-api","wallforge-agent","wallforge-recovery.timer"],capture_output=True,check=True).stdout
    assert before==after==b"active\nactive\nactive\n"
    print("PASS actual isolated APT HTTP timeout stops installer in package-index; previous services remain active")
    server.shutdown()
