#!/usr/bin/env python3
"""Independent native catalogue acceptance after unchanged service/native memory gates."""
import importlib.util,json,os,pathlib,socket,time
from apt_catalogue_checks import verify_catalogue
spec=importlib.util.spec_from_file_location('safe_apply_native',pathlib.Path(__file__).with_name('safe-apply-native.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native'
admin,viewer,anon=module.Client(),module.Client(),module.Client()
admin.login('wf-catalogue-admin','admin');viewer.login('wf-catalogue-viewer','viewer')
def get(c):return lambda path:c.call(path,status=(200,400,401,403,409,429,503))
verify_catalogue(get(admin),get(viewer),get(anon),True)
# Existing allowlist remains unchanged; no new package installation privilege.
admin.call('/api/host/services/action',dict(unit='bash',action='install',acknowledged=True),status=409)
module.evidence('actual native APT catalogue, installed/candidate and package ownership, no new install privileges')

# Separate catalogue workload after original native guards, with own warm-up.
# Preserve the strict 16 MiB private-memory guard; no threshold relaxation.
def private_dirty_clean(unit):
    pid=module.system('systemctl','show',unit,'--property=MainPID','--value').stdout.strip()
    assert int(pid)>0
    return sum(int(line.split()[1]) for line in pathlib.Path('/proc',pid,'smaps_rollup').read_text().splitlines() if line.startswith(('Private_Dirty:','Private_Clean:')))
route='/api/host/services/packages'
time.sleep(10.1) # separate authorized catalogue rate window, not a bypass
admin.call(route+'?limit=20');admin.call(route+'?q=nginx&limit=20')
before=[private_dirty_clean(u) for u in ('wallforge-api','wallforge-agent')];latencies=[]
for i in range(6):
    start=time.monotonic()
    result=admin.call(route+('?' if i%2==0 else '?q=nginx&')+'limit=20')
    assert len(result['items'])<=20
    latencies.append((time.monotonic()-start)*1000)
after=[private_dirty_clean(u) for u in ('wallforge-api','wallforge-agent')]
print(json.dumps(dict(catalogueSamples=6,catalogueP95Ms=max(latencies),beforeKiB=before,afterKiB=after)))
assert max(latencies)<15000 and all(a-b<16384 for a,b in zip(after,before))
module.evidence('separate catalogue repeated native read latency and process-memory guardrails')
