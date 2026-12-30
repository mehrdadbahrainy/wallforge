"""Isolated logging helper fixture; never runs the native installer."""
import pathlib, subprocess
source = pathlib.Path("ops/ubuntu/install.sh").read_text()
helper = source[:source.index("\nphase_start preflight")]
def run(script):
    return subprocess.run(["bash","-c",helper+"\n"+script],capture_output=True,text=True,timeout=25)
p=run("phase_start fixture\nwith_heartbeat sleep 16\nphase_end")
assert p.returncode==0 and "START fixture" in p.stdout and "Waiting for fixture" in p.stdout and "DONE fixture" in p.stdout and "FAILED" not in p.stderr,p
p=run("phase_start fixture\nwith_heartbeat bash -c 'exit 23'\nphase_end")
assert p.returncode==23 and "FAILED fixture (exit 23," in p.stderr and "DONE fixture" not in p.stdout,p
print("PASS phase start, heartbeat, completion and preserved failure status")
# Exercise isolated read-only final verifier with fake time, service status and HTTPS.
import contextlib, io, unittest.mock as mock
verification=source.split("<<'PYVERIFY'\n",1)[1].split("\nPYVERIFY",1)[0]
def final_case(active, healthy):
    fake=mock.Mock(); fake.getresponse.return_value.status=200
    fake.getresponse.return_value.read.return_value=b'{"status":"ok","version":"0.4.0","sourceCommit":"'+b'a'*40+b'"}' if healthy else b'{"status":"ok","version":"0.4.0","sourceCommit":"wrong"}'
    timer=iter(range(0,100,2))
    def metadata(path): return "0.4.0" if path.name=="VERSION.txt" else "a"*40
    with mock.patch("pathlib.Path.read_text",metadata),mock.patch("ssl.create_default_context"),mock.patch("subprocess.run",return_value=mock.Mock(returncode=0 if active else 1)),mock.patch("time.monotonic",side_effect=lambda:next(timer)),mock.patch("time.sleep"),mock.patch("http.client.HTTPSConnection",return_value=fake),contextlib.redirect_stdout(io.StringIO()):
        try:exec(compile(verification,"installer-final-verification","exec"),{})
        except SystemExit as exc:return str(exc)
    return "verified"
assert final_case(True,True)=="verified"
assert "Final verification failed" in final_case(False,True)
assert "Final verification failed" in final_case(True,False)
print("PASS bounded final phase refuses inactive service or mismatched build")
