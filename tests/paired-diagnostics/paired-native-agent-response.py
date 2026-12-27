#!/usr/bin/env python3
"""Issue #17, balanced same-runner/same-disposable-VM exact #28/#37 A/B.
Only the isolated VM's API directory is swapped; unchanged shared asset/agent/state verified.
Never run on production, existing local samples or a host Docker environment.
"""
import hashlib,importlib.util,json,os,pathlib,shutil,socket,statistics,time
spec=importlib.util.spec_from_file_location('workload',pathlib.Path(__file__).with_name('workload.py'))
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
SOURCE={'A':'bd338cd7b8fa7bb4f73a5353f2374e786792f307','B':'4ea969072c7344708caf23a7f290ef01e850db5e'}
BUNDLES={'A':pathlib.Path('/tmp/wf-paired-baseline'),'B':pathlib.Path('/tmp/wf-paired-fix')}
INSTALL=pathlib.Path('/opt/wallforge/api');STAGE=pathlib.Path('/opt/wallforge/.wfpaired-api-stage');PREVIOUS=pathlib.Path('/opt/wallforge/.wfpaired-api-previous')
SEQUENCE='ABBABAAB' # ABBA + BAAB; equal mean ordinal position, long-soak trials 4(A), 5(B).


def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()


def manifest(root):
    assert root.is_dir() and not root.is_symlink()
    result={}
    for p in sorted(root.rglob('*')):
        assert not p.is_symlink(),f'unexpected linked package entry {p.name}'
        if p.is_file():result[str(p.relative_to(root))]=digest(p)
    return result


def manifest_id(m):return hashlib.sha256(json.dumps(m,sort_keys=True).encode()).hexdigest()


def verify_bundles():
    for arm,bundle in BUNDLES.items():assert (bundle/'SOURCE_COMMIT.txt').read_text().strip()==SOURCE[arm]
    manifests={arm:manifest(bundle/'api') for arm,bundle in BUNDLES.items()}
    # Same frontend, runtime, apphost, dependencies and runtimeconfig; source changes only API assembly/PDB.
    differences=sorted(k for k in set(manifests['A'])|set(manifests['B']) if manifests['A'].get(k)!=manifests['B'].get(k))
    assert 'WallForge.Api.dll' in differences and set(differences)<={'WallForge.Api.dll','WallForge.Api.pdb'},differences
    assets={arm:manifest(bundle/'api'/'wwwroot') for arm,bundle in BUNDLES.items()};assert assets['A']==assets['B']
    common_files=('install-ubuntu.sh','wallforge-api.service','wallforge-agent.py','wallforge-agent.service','wallforge-recovery.service','wallforge-recovery.timer','wallforge-boot-recovery.service','wallforge-install-package','wallforge-install@.service','wallforge-boot-policy','wallforge-boot-policy@.service','pam-wallforge','sudoers-wallforge')
    for name in common_files:assert digest(BUNDLES['A']/name)==digest(BUNDLES['B']/name),name
    assert digest(pathlib.Path('/usr/local/libexec/wallforge-agent.py'))==digest(BUNDLES['A']/'wallforge-agent.py')
    assert digest(pathlib.Path('/etc/systemd/system/wallforge-api.service'))==digest(BUNDLES['A']/'wallforge-api.service')
    w.record(kind='verified-identical-assets-and-common-files',sources=SOURCE,apiManifests={arm:manifest_id(m) for arm,m in manifests.items()},wwwrootManifest=manifest_id(assets['A']),wwwrootFiles=len(assets['A']),onlyApiDifferences=differences,installedRootAgentSHA=digest(pathlib.Path('/usr/local/libexec/wallforge-agent.py')))
    return manifests


def seed_fingerprint():
    # Component hashes only. journalctl JSON key order is not a state change; canonicalize entries by key.
    # Ordered journal entries and all their values remain in the hash; no content is emitted.
    files={'dpkg':pathlib.Path('/var/lib/dpkg/status'),'passwd':pathlib.Path('/etc/passwd'),'group':pathlib.Path('/etc/group'),'cert':pathlib.Path('/opt/wallforge/tls/localhost.crt'),'ufw4':w.module.RULEFILES[0],'ufw6':w.module.RULEFILES[1]}
    result={name:digest(path) for name,path in files.items()}
    entries=[]
    for p in sorted(pathlib.Path('/var/lib/apt/lists').iterdir()):
        if p.is_file():entries.append([p.name,p.stat().st_size,p.stat().st_mtime_ns])
    result['aptIndexes']=hashlib.sha256(json.dumps(entries,separators=(',',':'),sort_keys=True).encode()).hexdigest()
    journal=w.module.system('journalctl','--unit','nginx.service','--lines=50','--no-pager','--output=json').stdout
    canonical=[json.loads(line) for line in journal.splitlines() if line.strip()]
    result['nginxJournal']=hashlib.sha256(json.dumps(canonical,separators=(',',':'),sort_keys=True).encode()).hexdigest()
    return result


def require_seed(seed,stage):
    actual=seed_fingerprint()
    differences=sorted(name for name in set(seed)|set(actual) if seed.get(name)!=actual.get(name))
    if differences:w.record(kind='seed-drift',stage=stage,changedCategories=differences,expected={k:seed.get(k) for k in differences},actual={k:actual.get(k) for k in differences})
    assert not differences,f'seed changed at {stage}: {differences}'


def verify_gc():
    cfg=json.loads((INSTALL/'WallForge.Api.runtimeconfig.json').read_text());assert cfg['runtimeOptions']['configProperties']['System.GC.Server'] is True
    env=pathlib.Path('/proc',str(w.pid('wallforge-api')),'environ').read_bytes().split(b'\0')
    assert not any(x.startswith((b'DOTNET_gcServer=',b'COMPlus_gcServer=')) for x in env)


def activate(arm,expected):
    assert not w.module.JOURNAL.exists(), 'Pending recovery state — refuse diagnostic binary swap'
    assert INSTALL.is_dir() and not INSTALL.is_symlink() and not STAGE.exists() and not PREVIOUS.exists()
    w.module.system('systemctl','stop','wallforge-api','wallforge-agent')
    assert not w.module.JOURNAL.exists(), 'Pending state after stop — refuse diagnostic binary swap'
    try:
        shutil.copytree(BUNDLES[arm]/'api',STAGE)
        w.module.system('chown','-R','root:root',str(STAGE));w.module.system('chmod','-R','go-w',str(STAGE))
        assert manifest(STAGE)==expected
        INSTALL.rename(PREVIOUS)
        try: STAGE.rename(INSTALL)
        except BaseException: PREVIOUS.rename(INSTALL);raise
        assert manifest(INSTALL)==expected
        shutil.rmtree(PREVIOUS)
    finally:
        if STAGE.exists():shutil.rmtree(STAGE)
    w.module.system('systemctl','start','wallforge-agent','wallforge-api')
    w.module.wait_for(lambda:w.module.system('curl','--cacert',w.module.CERT,'--fail','--silent',w.module.BASE+'/api/health',check=False).returncode==0,timeout=60)
    verify_gc()


def host_cpu():
    vals=[int(x) for x in pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
    return {'totalTicks':sum(vals),'idleTicks':vals[3]+vals[4],'stealTicks':vals[7],'loadAverage':os.getloadavg()}


def cpu_context(before,after):
    total=after['totalTicks']-before['totalTicks'];assert total>0
    return {'busyPercent':100*(total-(after['idleTicks']-before['idleTicks']))/total,'stealPercent':100*(after['stealTicks']-before['stealTicks'])/total,'loadBefore':before['loadAverage'],'loadAfter':after['loadAverage']}


def metrics(samples,initial,after,h0,h1):
    p95=sorted(samples)[int(len(samples)*.95)-1];growth={u:after[u]['privateKiB']-initial[u]['privateKiB'] for u in w.UNITS}
    cpu={u:1000*(after[u]['cpuTicks']-initial[u]['cpuTicks'])/initial[u]['cpuClockHz'] for u in w.UNITS}
    return {'pairs':len(samples),'p95Ms':p95,'medianMs':statistics.median(samples),'throughputPairsPerSecond':1000*len(samples)/sum(samples),'cpuMs':cpu,'cpuMsPerPair':{u:cpu[u]/len(samples) for u in w.UNITS},'privateGrowthKiB':growth,'beforeKiB':{u:initial[u]['privateKiB'] for u in w.UNITS},'afterKiB':{u:after[u]['privateKiB'] for u in w.UNITS},'hostCpu':cpu_context(h0,h1),'passOriginalCriteria':p95<8000 and all(v<16384 for v in growth.values())}


def run(admin,trial,arm,manifests,seed,previous_pids):
    require_seed(seed,f'before-trial-{trial}')
    activate(arm,manifests[arm])
    initial=w.processes(detail=True);expected={u:p['pid'] for u,p in initial.items()}
    assert expected['wallforge-api'] not in previous_pids;previous_pids.add(expected['wallforge-api'])
    w.record(kind='trial-start',trial=trial,arm=arm,source=SOURCE[arm],processes=initial,seedFingerprint=seed)
    for _ in range(5):w.pair(admin)
    warm=w.processes(expected,detail=True);h0=host_cpu();samples=[];count=180 if trial in (4,5) else 30;original=None
    w.record(kind='trial-warm5',trial=trial,arm=arm,processes=warm,host=h0)
    for i in range(1,count+1):
        result=w.pair(admin);samples.append(result['combinedMs']);w.record(kind='paired-request',trial=trial,arm=arm,index=i,**result)
        if i%5==0:w.record(kind='trial-resource-sample',trial=trial,arm=arm,index=i,processes=w.processes(expected,detail=(i%30==0)))
        if i==30:
            end=w.processes(expected,detail=True);original=metrics(samples,warm,end,h0,host_cpu())
            w.record(kind='original-guard-reproduction',trial=trial,arm=arm,**original)
    end=w.processes(expected,detail=True);long=metrics(samples,warm,end,h0,host_cpu())
    w.record(kind='trial-end',trial=trial,arm=arm,processes=end,**long)
    if count==180:
        time.sleep(45);w.record(kind='trial-idle45',trial=trial,arm=arm,processes=w.processes(expected,detail=True))
    require_seed(seed,f'after-trial-{trial}')
    assert manifest(INSTALL)==manifests[arm],'installed API manifest changed during trial'
    return original,long


def main():
    assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native' and not pathlib.Path('/.dockerenv').exists() and w.module.system('systemd-detect-virt',check=False).returncode==0
    w.DIR.mkdir(mode=0o700,exist_ok=False)
    assert w.module.system('dpkg-query','-W','-f=${Status}','nginx').stdout=='install ok installed'
    manifests=verify_bundles();verify_gc()
    admin=w.module.Client();admin.login('wf-paired-admin','admin');assert admin.call('/api/auth/me')['role']=='admin'
    seed=seed_fingerprint();w.record(kind='paired-provenance',sources=SOURCE,order=SEQUENCE,longTrials=[4,5],cpuCount=os.cpu_count(),kernel=w.module.system('uname','-r').stdout.strip(),seedFingerprint=seed)
    previous=set();results=[];failures=[]
    for trial,arm in enumerate(SEQUENCE,1):
        try:
            original,long=run(admin,trial,arm,manifests,seed,previous);results.append({'trial':trial,'arm':arm,'original':original,'long':long})
        except Exception as error:
            failures.append(trial);w.record(kind='trial-failed',trial=trial,arm=arm,errorType=type(error).__name__,reason=str(error) if isinstance(error,(RuntimeError,AssertionError)) else 'See prior stage evidence')
            if seed_fingerprint()!=seed:break # cannot fairly compare after state drift
    summary={}
    for arm in SOURCE:
        subset=[r['original'] for r in results if r['arm']==arm]
        if subset:
            summary[arm]={'n':len(subset),'p95MedianMs':statistics.median(r['p95Ms'] for r in subset),'medianRequestLatencyMs':statistics.median(r['medianMs'] for r in subset),'throughputMedianPairsPerSecond':statistics.median(r['throughputPairsPerSecond'] for r in subset),'apiCpuMedianMsPerPair':statistics.median(r['cpuMsPerPair']['wallforge-api'] for r in subset),'agentCpuMedianMsPerPair':statistics.median(r['cpuMsPerPair']['wallforge-agent'] for r in subset),'privateGrowthMedianKiB':statistics.median(r['privateGrowthKiB']['wallforge-api'] for r in subset),'allOriginalCriteriaMet':all(r['passOriginalCriteria'] for r in subset)}
    w.record(kind='paired-summary',order=SEQUENCE,results=results,failedTrials=failures,byArm=summary,diagnosticOnly=True)
    # Every failing original criterion remains red, even though later independent trials complete.
    assert len(results)==len(SEQUENCE) and not failures and all(r['original']['passOriginalCriteria'] for r in results)

if __name__=='__main__':main()
