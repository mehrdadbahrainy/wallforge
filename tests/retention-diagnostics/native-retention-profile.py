#!/usr/bin/env python3
"""Issue #17, separate disposable native allocation/retention diagnostics.
Controlled GC dumps force GC only in the explicitly instrumented retention arm.
Raw dumps/traces never become artifacts and are deleted inside the disposable VM.
"""
import argparse, importlib.util, json, os, pathlib, re, signal, socket, subprocess, time
spec=importlib.util.spec_from_file_location('workload',pathlib.Path(__file__).with_name('workload.py'))
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
RAW=pathlib.Path('/var/lib/wallforge')
ROOT='/opt/wf-retention-runtime'
TOOLS='/opt/wf-retention-tools'


def diagnostic_command(pid,tool,args):
    # Same user and private mount namespace, no socket forwarding or permission weakening.
    return ['nsenter','--target',str(pid),'--mount','--','setpriv','--reuid=wallforge-api','--regid=wallforge-api','--clear-groups','env',f'DOTNET_ROOT={ROOT}','HOME=/var/lib/wallforge','DOTNET_CLI_HOME=/var/lib/wallforge','/usr/bin/prlimit','--fsize=268435456','--',f'{TOOLS}/{tool}',*args]


def snapshot(client,run,stage,expected):
    path=RAW/f'wf17-retention-{run}-{stage}.gcdump'
    assert not path.exists()
    pre=w.processes(expected,detail=True);w.record(kind='pre-controlled-full-gc',run=run,stage=stage,processes=pre)
    try:
        result=subprocess.run(diagnostic_command(expected['wallforge-api'],'dotnet-gcdump',['collect','--process-id',str(expected['wallforge-api']),'--output',str(path),'--timeout','90']),capture_output=True,timeout=120)
        assert result.returncode==0 and path.is_file() and path.stat().st_size>100,'controlled GC heap summary capture failed'
        time.sleep(2)
        post=w.processes(expected,detail=True);w.record(kind='post-controlled-full-gc',run=run,stage=stage,processes=post,privateDeltaKiB={u:post[u]['privateKiB']-pre[u]['privateKiB'] for u in w.UNITS})
        # Offline, no external symbols/network, textual type/count/size summary only.
        report=subprocess.run(['unshare','--net','--','env',f'DOTNET_ROOT={ROOT}',f'{TOOLS}/dotnet-gcdump','report',str(path)],capture_output=True,timeout=90,check=True,text=True)
        assert 100<len(report.stdout)<1024*1024,'unexpected retained-heap aggregate report size'
        # Tool report contains aggregate type names, counts and bytes, not object values.
        safe='\n'.join(''.join(c for c in line if c.isprintable() or c=='\t')[:1000] for line in report.stdout.splitlines())
        (w.DIR/f'retained-run{run}-{stage}.txt').write_text(safe+'\n')
        w.record(kind='retained-summary-saved',run=run,stage=stage,reportBytes=len(safe.encode()),captureBytes=path.stat().st_size)
    finally:
        path.unlink(missing_ok=True)


def traced_pairs(client,run,stage,count,expected):
    path=RAW/f'wf17-allocation-{run}-{stage}.nettrace'
    assert not path.exists()
    command=diagnostic_command(expected['wallforge-api'],'dotnet-trace',['collect','--process-id',str(expected['wallforge-api']),'--profile','gc-verbose','--buffersize','64','--output',str(path),'--duration','00:00:06:00'])
    process=subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(3);assert process.poll() is None,'allocation trace collector could not attach'
        w.record(kind='allocation-trace-start',run=run,stage=stage,processes=w.processes(expected,detail=True))
        times=[]
        for i in range(count):
            value=w.pair(client);times.append(value['combinedMs'])
            w.record(kind='allocation-pair',run=run,stage=stage,index=i+1,**value)
        w.record(kind='allocation-trace-workload-complete',run=run,stage=stage,processes=w.processes(expected,detail=True),pairs=count,p95Ms=sorted(times)[int(len(times)*.95)-1])
        if process.poll() is None:process.send_signal(signal.SIGINT)
        try:process.wait(timeout=45)
        except subprocess.TimeoutExpired:process.kill();process.wait();raise RuntimeError('allocation trace did not stop cleanly')
        assert path.is_file() and 1000<path.stat().st_size<256*1024*1024,'allocation trace absent or over budget'
        # Offline, no raw trace or stack addresses leave the VM. Pinned analyzer outputs aggregate sampled types/frames only.
        result=subprocess.run(['unshare','--net','--','env',f'DOTNET_ROOT={ROOT}',f'{ROOT}/dotnet','/opt/wf-retention-analyzer/TraceSummary.dll',str(path)],capture_output=True,text=True,timeout=120)
        assert len(result.stdout)<1024*1024,'allocation summary too large'
        out=json.loads(result.stdout.strip().splitlines()[-1]);assert isinstance(out,dict)
        (w.DIR/f'alloc-run{run}-{stage}.json').write_text(json.dumps(out,indent=2))
        w.record(kind='allocation-summary-saved',run=run,stage=stage,samples=out.get('allocationSamples'),resolvedStackSamples=out.get('resolvedStackSamples'),sampledBytes=out.get('sampledBytes'),collections=out.get('collections'))
        assert result.returncode==0 and out.get('allocationSamples',0)>0 and out.get('resolvedStackSamples',0)>0,'allocation trace had no usable sampled stacks'
    finally:
        if process.poll() is None:
            process.kill();process.wait()
        path.unlink(missing_ok=True)
        pathlib.Path(str(path)+'.etlx').unlink(missing_ok=True)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True);parser.add_argument('--arm',choices=['baseline','retention','allocation'],required=True);a=parser.parse_args()
    assert re.fullmatch('[a-f0-9]{40}',a.source)
    assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native' and w.module.system('systemd-detect-virt',check=False).returncode==0 and not pathlib.Path('/.dockerenv').exists()
    assert pathlib.Path('/tmp/wf-bundle/SOURCE_COMMIT.txt').read_text().strip()==a.source
    assert w.module.system('dpkg-query','-W','-f=${Status}','nginx').stdout=='install ok installed'
    w.DIR.mkdir(mode=0o700,exist_ok=False)
    admin=w.module.Client();admin.login('wf-retention-admin','admin');assert admin.call('/api/auth/me')['role']=='admin'
    w.record(kind='provenance',source=a.source,arm=a.arm,cpuCount=os.cpu_count(),kernel=w.module.system('uname','-r').stdout.strip(),gcPolicy='unchanged packaged default')
    failed=[];results=[]
    if a.arm=='baseline':
        # Exact uninstrumented five-warmup/30-pair criterion and additional 180-pair soak; no controlled GC.
        result=w.run(admin,1,180,False);results.append(result)
    else:
        for run in (1,2):
            try:
                w.restart();initial=w.processes(detail=True);expected={u:p['pid'] for u,p in initial.items()}
                w.record(kind='controlled-run-start',run=run,arm=a.arm,processes=initial)
                if a.arm=='retention':
                    for _ in range(5):w.pair(admin)
                    snapshot(admin,run,'warm5',expected)
                    for i in range(30):w.record(kind='retention-pair',run=run,index=i+1,**w.pair(admin))
                    snapshot(admin,run,'pair30',expected)
                    for i in range(30,180):w.record(kind='retention-pair',run=run,index=i+1,**w.pair(admin))
                    snapshot(admin,run,'pair180',expected)
                    time.sleep(45);w.record(kind='controlled-idle45',run=run,processes=w.processes(expected,detail=True))
                else:
                    # Cold five warmup + 30 service pairs contrasted with later 150 pairs, no forced collection.
                    traced_pairs(admin,run,'cold35',35,expected)
                    traced_pairs(admin,run,'steady150',150,expected)
                    time.sleep(45);w.record(kind='controlled-idle45',run=run,processes=w.processes(expected,detail=True))
                results.append(run)
            except Exception as error:
                failed.append(run);w.record(kind='controlled-run-failed',run=run,errorType=type(error).__name__,reason=str(error) if isinstance(error,(RuntimeError,AssertionError)) else 'See prior stage evidence')
    w.record(kind='retention-profile-summary',arm=a.arm,results=results,failedRuns=failed,diagnosticOnly=True)
    assert not failed and (results==[True] if a.arm=='baseline' else results==[1,2])

if __name__=='__main__':main()
