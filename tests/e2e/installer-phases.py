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
