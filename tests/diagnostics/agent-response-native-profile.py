#!/usr/bin/env python3
"""Issue #17, isolated native VM diagnostics only. Never run on production.
No product settings or original acceptance gate changes. Only numeric aggregate evidence.
"""
import argparse, datetime, importlib.util, json, os, pathlib, re, signal, socket, statistics, subprocess, time, urllib.error, urllib.request

spec=importlib.util.spec_from_file_location('safe_apply_native',pathlib.Path(__file__).with_name('safe-apply-native.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
UNITS=('wallforge-api','wallforge-agent')
DIR=pathlib.Path('/var/tmp/wf17-evidence'); REPORT=DIR/'native-memory.jsonl'
PROVIDER='System.Runtime[dotnet.gc.heap.total_allocated,dotnet.gc.last_collection.heap.size,dotnet.gc.last_collection.memory.committed_size,dotnet.gc.last_collection.heap.fragmentation.size,dotnet.gc.collections,dotnet.gc.pause.time,dotnet.process.memory.working_set,dotnet.process.cpu.time,dotnet.thread_pool.thread.count,dotnet.thread_pool.queue.length]'


def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def record(**entry):
    with REPORT.open('a') as out:out.write(json.dumps({'utc':utc(),**entry},sort_keys=True)+'\n')
    print(json.dumps(entry,sort_keys=True),flush=True)


def pid(unit):
    value=int(module.system('systemctl','show',unit,'--property=MainPID','--value').stdout.strip())
    assert value>0,unit
    return value


def numeric_fields(path, wanted):
    values={}
    for line in path.read_text().splitlines():
        if ':' in line:
            name,val=line.split(':',1)
            if name in wanted:values[name]=int(val.split()[0])
    return values


def mappings(proc):
    # Never emit mapping names/paths or addresses. Aggregate private KiB by coarse type.
    result={name:{'Private_Clean':0,'Private_Dirty':0} for name in ('anonymous','heap','stack','file','other')}
    current='other'
    for line in (proc/'smaps').read_text().splitlines():
        if re.match(r'^[0-9a-f]+-[0-9a-f]+ ',line):
            fields=line.split(maxsplit=5);name=fields[5] if len(fields)>5 else ''
            current='heap' if name=='[heap]' else 'stack' if name.startswith('[stack') else 'anonymous' if not name or name.startswith('[anon') else 'file' if name.startswith('/') else 'other'
        elif line.startswith(('Private_Clean:','Private_Dirty:')):
            key,val=line.split(':',1);result[current][key]+=int(val.split()[0])
    return result


def processes(expected=None,detail=False):
    out={}
    for unit in UNITS:
        value=pid(unit)
        if expected is not None:assert value==expected[unit],f'{unit} restarted during measurement'
        proc=pathlib.Path('/proc',str(value))
        rollup=numeric_fields(proc/'smaps_rollup',{'Rss','Pss','Pss_Anon','Pss_File','Pss_Shmem','Private_Clean','Private_Dirty','Anonymous','Swap','Private_Hugetlb'})
        assert 'Private_Clean' in rollup and 'Private_Dirty' in rollup
        status=numeric_fields(proc/'status',{'VmSize','VmRSS','RssAnon','RssFile','RssShmem','Threads','FDSize'})
        stat_fields=(proc/'stat').read_text().rsplit(')',1)[1].split()
        cpu_ticks=int(stat_fields[11])+int(stat_fields[12])
        out[unit]={'pid':value,'cpuTicks':cpu_ticks,'cpuClockHz':os.sysconf('SC_CLK_TCK'),'privateKiB':rollup['Private_Clean']+rollup['Private_Dirty'],'rollupKiB':rollup,'status':status,'fdCount':len(list((proc/'fd').iterdir()))}
        if detail:out[unit]['mappingPrivateKiB']=mappings(proc)
    return out


def request_bytes(client,path):
    # Authenticated exact native HTTP path; report byte lengths, never response bodies or tokens.
    headers={'X-WallForge-CSRF':client.token} if client.token else {}
    req=urllib.request.Request(module.BASE+path,headers=headers)
    start=time.monotonic()
    try:
        with client.opener.open(req,timeout=55) as resp:code=resp.status;raw=resp.read()
    except urllib.error.HTTPError as error:code=error.code;raw=error.read()
    elapsed=(time.monotonic()-start)*1000
    if code!=200:
        # Preserve status and safe category only; the raw journal/body may contain sensitive fixture material.
        record(kind='http-failure',path=path,status=code,bytes=len(raw),elapsedMs=elapsed)
        raise RuntimeError(f'{path} HTTP {code}')
    data=json.loads(raw)
    assert isinstance(data,dict)
    if path.endswith('/inventory'):
        assert data.get('units') and isinstance(data.get('catalog'),list)
        return {'elapsedMs':elapsed,'bytes':len(raw),'units':len(data['units']),'packages':len(data['catalog'])}
    assert isinstance(data.get('entries'),list)
    return {'elapsedMs':elapsed,'bytes':len(raw),'entries':len(data['entries'])}


def pair(client):
    start=time.monotonic();inventory=request_bytes(client,'/api/host/services/inventory');journal=request_bytes(client,'/api/host/services/logs?unit=nginx.service')
    return {'combinedMs':(time.monotonic()-start)*1000,'inventory':inventory,'journal':journal}


def restart():
    module.system('systemctl','stop','wallforge-api','wallforge-agent')
    module.system('systemctl','start','wallforge-agent','wallforge-api')
    module.wait_for(lambda:module.system('curl','--cacert',module.CERT,'--fail','--silent',module.BASE+'/api/health',check=False).returncode==0,timeout=60)


def start_counters(value):
    output=pathlib.Path('/var/lib/wallforge/wf17-counters.csv')
    output.unlink(missing_ok=True)
    # Same native PID, only its private mount namespace: no changing service settings or socket permissions.
    command=['nsenter','--target',str(value),'--mount','--','setpriv','--reuid=wallforge-api','--regid=wallforge-api','--clear-groups','env','DOTNET_ROOT=/opt/wf17-runtime','HOME=/var/lib/wallforge','DOTNET_CLI_HOME=/var/lib/wallforge','/opt/wf17-tools/dotnet-counters','collect','--process-id',str(value),'--counters',PROVIDER,'--refresh-interval','1','--format','csv','--output',str(output),'--duration','00:00:05:00']
    log=(DIR/'counters-tool.txt').open('w');process=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT)
    time.sleep(3)
    if process.poll() is not None:
        log.close();raise RuntimeError('dotnet-counters could not attach to disposable private diagnostic socket')
    record(kind='counters-started',pid=value,toolVersion='10.0.750501',provider=PROVIDER)
    return process,log,output


def finish_counters(handle):
    process,log,output=handle
    if process.poll() is None:process.send_signal(signal.SIGINT)
    try:process.wait(timeout=20)
    except subprocess.TimeoutExpired:process.kill();process.wait()
    log.close()
    assert output.is_file() and output.stat().st_size>100, 'Numeric runtime counters were not collected'
    data=output.read_text();assert 'dotnet.gc.' in data,'Expected runtime GC measurements not observed'
    # Only known numeric System.Runtime metrics, no heap dump or request data.
    (DIR/'runtime-counters.csv').write_text(data)
    record(kind='counters-collected',bytes=len(data.encode()),toolExit=process.returncode)


def run(client,password,registry_expected,index,soak,diagnostic=False):
    restart()
    # Both historical baseline and candidate get a genuine new login before
    # identical warmups/measurement. 0.3.9+ must reject the old cookie after
    # restart; the fixed historical ticket must still work. No thresholds,
    # measured pairs, samples, or warmup count change.
    client.call('/api/auth/me',status=401 if registry_expected else 200)
    client.login('wf-memory-admin','admin',password)
    before=processes(detail=True);expected={u:p['pid'] for u,p in before.items()};handle=None
    record(kind='start',run=index,instrumented=diagnostic,processes=before)
    try:
        if diagnostic:handle=start_counters(expected['wallforge-api'])
        for _ in range(5):pair(client)
        warm=processes(expected,detail=True);record(kind='after-five-warmup',run=index,processes=warm)
        samples=[]
        for i in range(1,soak+1):
            result=pair(client);samples.append(result['combinedMs'])
            record(kind='pair',run=index,index=i,**result)
            if i%5==0:record(kind='sample',run=index,index=i,processes=processes(expected,detail=(i%30==0)))
            if i==30:
                after=processes(expected,detail=True);p95=sorted(samples)[int(len(samples)*.95)-1]
                delta={u:after[u]['privateKiB']-warm[u]['privateKiB'] for u in UNITS}
                valid=p95<8000 and all(v<16384 for v in delta.values())
                record(kind='original-guard-reproduction',run=index,instrumented=diagnostic,p95Ms=p95,privateGrowthKiB=delta,passCriteriaMet=valid,beforeKiB={u:warm[u]['privateKiB'] for u in UNITS},afterKiB={u:after[u]['privateKiB'] for u in UNITS},serialPairsPerSecond=1000*len(samples)/sum(samples),cpuMs={u:1000*(after[u]['cpuTicks']-warm[u]['cpuTicks'])/warm[u]['cpuClockHz'] for u in UNITS})
        end=processes(expected,detail=True)
        record(kind='soak-complete',run=index,pairs=soak,processes=end,p95Ms=sorted(samples)[int(len(samples)*.95)-1],serialPairsPerSecond=1000*len(samples)/sum(samples),cpuMs={u:1000*(end[u]['cpuTicks']-warm[u]['cpuTicks'])/warm[u]['cpuClockHz'] for u in UNITS})
        time.sleep(45);record(kind='idle45',run=index,processes=processes(expected,detail=True))
        return valid
    finally:
        if handle:finish_counters(handle)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True);parser.add_argument('--mode',choices=['server','workstation'],required=True);args=parser.parse_args()
    assert re.fullmatch('[a-f0-9]{40}',args.source)
    assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native' and module.system('systemd-detect-virt',check=False).returncode==0 and not pathlib.Path('/.dockerenv').exists()
    DIR.mkdir(mode=0o700,exist_ok=False)
    assert pathlib.Path('/tmp/wf-bundle/SOURCE_COMMIT.txt').read_text().strip()==args.source
    assert module.system('dpkg-query','-W','-f=${Status}','nginx').stdout=='install ok installed'
    c=module.Client();password=c.login('wf-memory-admin','admin');meta=c.call('/api/auth/me');assert meta['role']=='admin'
    version=tuple(map(int,c.call('/api/health')['version'].split('.')));registry_expected=version>=(0,3,9)
    assert ('absoluteExpiresAtUtc' in meta)==registry_expected
    record(kind='provenance',source=args.source,gcMode=args.mode,kernel=module.system('uname','-r').stdout.strip(),cpuCount=os.cpu_count(),memTotalKiB=numeric_fields(pathlib.Path('/proc/meminfo'),{'MemTotal'})['MemTotal'],packageVersions=module.system('dpkg-query','-W','-f=${Package}=${Version}\\n','ufw','nginx','libpam0g').stdout.splitlines())
    results=[];failures=[]
    for index,pairs,diagnostic in [(1,30,False),(2,30,False),(3,180,False),(4,180,True)]:
        try:results.append({'run':index,'instrumented':diagnostic,'passCriteriaMet':run(c,password,registry_expected,index,pairs,diagnostic)})
        except Exception as error:
            # Keep partial evidence and avoid leaking error bodies or secrets into artifacts.
            failures.append(index);record(kind='run-failed',run=index,errorType=type(error).__name__,reason=str(error) if isinstance(error,(RuntimeError,AssertionError)) else 'See prior stage evidence')
    record(kind='summary',results=results,failedRuns=failures,diagnosticOnly=True)
    # The diagnostic workflow remains red on a strict uninstrumented reproduction failure or incomplete evidence.
    assert not failures and len(results)==4 and all(r['passCriteriaMet'] for r in results if not r['instrumented'])

if __name__=='__main__':main()
