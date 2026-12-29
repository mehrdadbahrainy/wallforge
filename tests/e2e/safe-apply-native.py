#!/usr/bin/env python3
"""Run only on disposable native Ubuntu VM launched by CI. Exercises actual HTTP/PAM/UFW/systemd."""
import argparse
import concurrent.futures
import hashlib
import http.cookiejar
import json
import os
import pathlib
import re
import secrets
import shlex
import ssl
import socket
import statistics
import subprocess
import time
import urllib.error
import urllib.request

BASE='https://127.0.0.1:5443'
CERT='/opt/wallforge/tls/localhost.crt'
JOURNAL=pathlib.Path('/var/lib/wallforge-agent/pending.json')
DISABLED=pathlib.Path('/var/lib/wallforge-agent/disabled-rules.json')
RULEFILES=[pathlib.Path('/etc/ufw/user.rules'),pathlib.Path('/etc/ufw/user6.rules')]
PREFIX='/api/host/firewall/changes/'


def system(*args,check=True,**kw):
    return subprocess.run(args,check=check,capture_output=True,text=True,**kw)


def evidence(label):print('PASS '+label,flush=True)


def udp_fixture_ready(process,label):
    # The same single five-second readiness gate; if it fails, preserve
    # only bounded already-readable child diagnostics, without retrying.
    import select
    ready,_,_=select.select([process.stdout],[],[],5)
    line=process.stdout.readline().strip() if ready else ''
    if ready and line=='ready':return
    stderr=''
    if process.stderr is not None and select.select([process.stderr],[],[],0)[0]:
        stderr=os.read(process.stderr.fileno(),1024).decode('utf-8','replace')
    raise AssertionError((label,'UDP fixture not ready',bool(ready),process.poll(),line[:128],stderr))


def expected_ufw_version():
    # Independent test oracle: exact signed distribution package identities,
    # never select an expectation from the API or installed agent's allowlist.
    release={}
    for line in pathlib.Path('/etc/os-release').read_text().splitlines():
        key,sep,value=line.partition('=')
        if sep and key in ('ID','VERSION_ID'):
            assert key not in release
            words=shlex.split(value);assert len(words)==1
            release[key]=words[0]
    assert release.get('ID')=='ubuntu'
    expected={'22.04':'0.36.1-4ubuntu0.1','24.04':'0.36.2-6'}[release['VERSION_ID']]
    observed=system('/usr/bin/dpkg-query','-W','-f=${Status}\n${Version}\n${Architecture}\n','ufw').stdout.splitlines()
    assert observed==['install ok installed',expected,'all'],(release,observed)
    return expected


def snapshot():return [hashlib.sha256(p.read_bytes()).hexdigest() for p in RULEFILES]


def wait_for(test,timeout=125):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if test():return
        time.sleep(1)
    raise AssertionError('Condition not met before deadline')


class Client:
    login_posts=0  # Fixture-only counter, all root clients share the API IP bucket.
    def __init__(self):
        context=ssl.create_default_context(cafile=CERT)
        self.opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.token=None
    def call(self,path,body=None,status=200,csrf=True):
        headers={}
        if body is not None:headers['Content-Type']='application/json'
        if csrf and self.token:headers['X-WallForge-CSRF']=self.token
        if path=='/api/auth/login' and body is not None:Client.login_posts+=1
        req=urllib.request.Request(BASE+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
        try:
            with self.opener.open(req,timeout=55) as resp:code=resp.status;raw=resp.read()
        except urllib.error.HTTPError as ex:code=ex.code;raw=ex.read()
        allowed=status if isinstance(status,tuple) else (status,)
        assert code in allowed,(path,code,status,raw[:1000])
        parsed=json.loads(raw) if raw else None
        return (code,parsed) if isinstance(status,tuple) else parsed
    def login(self,name,role,password=None):
        if password is None:
            password=secrets.token_hex(24)
            system('useradd','-m','-s','/bin/bash',name)
            system('usermod','-aG','wallforge-'+role,name)
            system('chpasswd',input=f'{name}:{password}\n')
        self.token=self.call('/api/auth/csrf')['token']
        self.call('/api/auth/login',{'userName':name,'password':password})
        self.token=self.call('/api/auth/csrf')['token']
        assert self.call('/api/auth/me')['role']==role
        return password
    def preview(self,rule=None,op='create',index=None,status=200):
        change=dict(operation=op,index=index,rule=rule)
        if op in ('update','delete'):
            current=self.call('/api/host/firewall/rules')
            change.update(snapshot=current['snapshot'],identity=next(row['identity'] for row in current['rules'] if row['position']==index))
        return self.call(PREFIX+'preview',change,status)
    def row_preview(self,op,port,family=4,status=200):
        inv=self.call('/api/host/firewall/rules')
        row=next(r for r in inv['rules'] if r['rule'] and r['rule']['portStart']==port and r['rule']['family']==family and r['enabled']==(op=='rule-disable'))
        return self.call(PREFIX+'preview',dict(operation=op,index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']),status)
    def row_change(self,op,port,family=4,confirm=True):
        cid=self.row_preview(op,port,family)['changeId'];assert self.change('apply',cid)['pending']
        if confirm:self.change('confirm',cid)
        return cid
    def change(self,op,cid,status=200):
        return self.call(PREFIX+op,dict(changeId=cid),status)
    def pending(self):return self.call(PREFIX+'pending')
    def rules(self):return self.call('/api/host/firewall')['rules']


def rule(port=18080,family=4,action='allow'):
    return dict(family=family,action=action,protocol='tcp',source='198.18.0.2/32' if family==4 else '2001:db8:31::2/128',
                destination='198.18.0.1/32' if family==4 else '2001:db8:31::1/128',portStart=port,portEnd=port)


def begin(c,r):
    plan=c.preview(r);cid=plan['changeId'];p=c.change('apply',cid);assert p['pending'] and p['changeId']==cid;return cid


def network_setup():
    system('ip','netns','add','wf-peer')
    system('ip','link','add','wf-veth','type','veth','peer','name','wf-peer-veth')
    system('ip','link','set','wf-peer-veth','netns','wf-peer')
    # Avoid IPv6 tentative-address/DAD race: listeners must be proven alive before
    # any deny test, otherwise a closed port could masquerade as firewall enforcement.
    system('ip','addr','add','198.18.0.1/24','dev','wf-veth')
    system('ip','-6','addr','add','2001:db8:31::1/64','dev','wf-veth','nodad')
    system('ip','-n','wf-peer','addr','add','198.18.0.2/24','dev','wf-peer-veth')
    system('ip','-n','wf-peer','-6','addr','add','2001:db8:31::2/64','dev','wf-peer-veth','nodad')
    system('ip','link','set','wf-veth','up');system('ip','-n','wf-peer','link','set','wf-peer-veth','up');system('ip','-n','wf-peer','link','set','lo','up')
    assert 'Status: inactive' in system('ufw','status').stdout,'Disposable guest should start with UFW inactive.'
    content=pathlib.Path('/tmp/wf-safe-probe');content.mkdir(exist_ok=True);(content/'index.html').write_text('WallForge isolated test listener')
    processes=[subprocess.Popen(['python3','-m','http.server',str(port),'--bind',address,'--directory',str(content)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
               for port,address in [(18080,'198.18.0.1'),(18081,'198.18.0.1'),(18082,'198.18.0.1'),(18080,'2001:db8:31::1'),(18081,'2001:db8:31::1'),(18082,'2001:db8:31::1')]]
    time.sleep(2)
    for proc in processes:
        assert proc.poll() is None, proc.stderr.read()
    for family in (4,6):
        for port in (18080,18081,18082):
            assert probe(family,port,expected=True),(family,port)
    evidence('positive IPv4/IPv6 listeners and peer connectivity before enabling UFW')
    system('ufw','allow','22/tcp')  # Disposable VM's existing Multipass SSH route only.
    system('ufw','default','deny','incoming');system('ufw','default','allow','outgoing');system('ufw','--force','enable')
    return processes


def probe(family=4,port=18080,expected=None):
    host='198.18.0.1' if family==4 else '[2001:db8:31::1]'
    result=system('ip','netns','exec','wf-peer','curl','--noproxy','*','--max-time','2','-fsS',f'http://{host}:{port}/',check=False)
    ok=result.returncode==0
    if expected is not None and ok!=expected:
        print(json.dumps({'probeFamily':family,'port':port,'expected':expected,'exit':result.returncode,'stderr':result.stderr,
                          'listeners':system('ss','-ltnp').stdout,'hostAddress':system('ip','addr','show','wf-veth').stdout,
                          'peerAddress':system('ip','-n','wf-peer','addr','show','wf-peer-veth').stdout}),flush=True)
    return ok


def status_details_native_state():
    paths=('/etc/default/ufw','/etc/ufw/ufw.conf','/etc/ufw/sysctl.conf',
           '/etc/ufw/user.rules','/etc/ufw/user6.rules','/etc/ufw/before.rules','/etc/ufw/before6.rules',
           '/etc/ufw/after.rules','/etc/ufw/after6.rules')
    return ([pathlib.Path(p).read_bytes() for p in paths],
            system('iptables','-S').stdout,system('ip6tables','-S').stdout,
            sorted(line.split()[0] for line in pathlib.Path('/proc/modules').read_text().splitlines()))


def status_details_browser_gate(phase,admin):
    """Mandatory installed read-only browser on disposable native VM only.
    Pending uses relay-ready before root creates a normal journal; inactive
    uses no UFW rule or numbered deletion at all. Root validates exact state."""
    if os.environ.get('WALLFORGE_D1_BROWSER_GATE')!='1':return
    import stat
    assert phase in ('active','pending','inactive')
    assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native'
    gate=pathlib.Path('/var/tmp/wf-d1-browser-gate-'+phase)
    gate.mkdir(mode=0o700)
    def send(name,value):
        tmp=gate/(name+'.tmp');tmp.write_text(value+'\n');tmp.replace(gate/name)
    def receive(name,timeout):
        path=gate/name;wait_for(path.is_file,timeout)
        info=path.lstat();assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_size<=32
        return path.read_text().strip()
    assert not JOURNAL.exists() and not DISABLED.exists()
    assert system('ufw','status','numbered').stdout.splitlines()[0]==('Status: inactive' if phase=='inactive' else 'Status: active')
    original=status_details_native_state()
    try:
        # D1 explicit cooldown after backend read; wait before creating journal.
        time.sleep(3.1)
        if phase=='active':
            # Three root logins share the loopback IP fixed-window quota with
            # D1's active admin/viewer and pending admin. Reset before first
            # browser relay only, without modifying product rate or timers.
            root_logins=Client.login_posts;assert root_logins==3
            assert status_details_native_state()==original and not JOURNAL.exists() and not DISABLED.exists()
            start=time.monotonic();deadline=start+61
            while time.monotonic()<deadline:time.sleep(max(0,deadline-time.monotonic()))
            assert time.monotonic()-start>=61 and Client.login_posts==root_logins
            assert status_details_native_state()==original and not JOURNAL.exists() and not DISABLED.exists()
            evidence('D1 before active browser full login window elapsed with exact idle preimage and no root login')
        if phase=='pending':
            send('ready','RELAY')
            assert receive('relay-ready',120)=='READY'
            assert not JOURNAL.exists() and not DISABLED.exists()
            relay=status_details_native_state()
            cid=begin(admin,rule(18081))
            journal=JOURNAL.read_bytes();postimage=status_details_native_state()
            browser_ok=False
            try:
                send('ready','READY')
                browser_ok=receive('browser-done',55)=='PASS'
                assert JOURNAL.exists() and JOURNAL.read_bytes()==journal and status_details_native_state()==postimage
            finally:
                if JOURNAL.exists():admin.change('rollback',cid)
                assert status_details_native_state()==relay and not JOURNAL.exists() and not DISABLED.exists()
                send('no-pending','READY')
            assert receive('done',150)=='PASS' and browser_ok,'Installed native D1 pending browser did not pass'
        else:
            send('ready','READY')
            assert receive('done',600)=='PASS',f'Installed native D1 {phase} browser did not pass'
        assert status_details_native_state()==original and not JOURNAL.exists() and not DISABLED.exists()
        assert system('ufw','status','numbered').stdout.splitlines()[0]==('Status: inactive' if phase=='inactive' else 'Status: active')
        evidence('mandatory installed D1 browser '+phase+' phase passed with exact native no-write proof')
    finally:
        for marker in ('ready','relay-ready','browser-done','no-pending','done'):
            (gate/marker).unlink(missing_ok=True)
            (gate/(marker+'.tmp')).unlink(missing_ok=True)
        gate.rmdir()


def status_details_acceptance(admin,viewer,baseline):
    # No fixture policy writes. Observe exact existing active stock state and
    # check bytes, chains and module identities before/after the new GET.
    route='/api/host/firewall/status-details'
    def state():
        paths=('/etc/default/ufw','/etc/ufw/ufw.conf','/etc/ufw/sysctl.conf',
               '/etc/ufw/before.rules','/etc/ufw/before6.rules','/etc/ufw/after.rules','/etc/ufw/after6.rules')
        return ([pathlib.Path(p).read_bytes() for p in paths],
                system('iptables','-S').stdout,system('ip6tables','-S').stdout,
                sorted(line.split()[0] for line in pathlib.Path('/proc/modules').read_text().splitlines()))
    before=state()
    Client().call(route,status=401);viewer.call(route,status=403)
    admin.call(route+'?report=raw&chain=INPUT',status=400)
    details=admin.call(route)
    assert details['readOnly'] and not details['manageable'] and details['observedUfwVersion']==expected_ufw_version()
    assert details['configurationStatus']=='known' and details['observedManagedStatus']=='active' and details['agreement']=='matches',details
    assert details['effectivePolicy']=='not-inspected' and details['issues']==[]
    assert details['configuration']==dict(enabled=True,ipv6=True,logging='low',incoming='deny',outgoing='allow',routed='deny',application='skip',manageBuiltins=False),details
    assert len(json.dumps(details))<1024 and snapshot()==baseline and state()==before and not JOURNAL.exists() and not DISABLED.exists()
    evidence('actual installed D1 typed read-only UFW configured/managed status, role and arbitrary-query denial, byte-identical config/rules/live chains/module identities and no pending write')
    status_details_browser_gate('active',admin)
    status_details_browser_gate('pending',admin)


def framework_provenance_acceptance(admin,viewer,baseline):
    # P5A0 real stock endpoint and an independent subprocess allowlist trace
    # of the installed agent helper. Faults use separate root-owned temporary
    # file sources only; never alter actual framework, config or kernel paths.
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and os.geteuid()==0 and socket.gethostname()=='wf-native'
    assert system('systemd-detect-virt',check=False).returncode==0
    import importlib.util,sys,tempfile
    from unittest import mock
    route='/api/host/firewall/framework-provenance';names=('before.rules','before6.rules','after.rules','after6.rules')
    installed=pathlib.Path('/etc/ufw');shipped=pathlib.Path('/usr/share/ufw/iptables')
    paths=[base/name for base in (installed,shipped) for name in names]+[*RULEFILES,pathlib.Path('/etc/ufw/ufw.conf'),pathlib.Path('/etc/default/ufw'),pathlib.Path('/etc/ufw/sysctl.conf')]
    def state():
        return ([(p.read_bytes(),p.stat().st_mode,p.stat().st_uid,p.stat().st_gid) for p in paths],
                system('iptables','-S').stdout,system('ip6tables','-S').stdout,
                sorted(line.split()[0] for line in pathlib.Path('/proc/modules').read_text().splitlines()))
    before=state();assert not JOURNAL.exists() and not DISABLED.exists()
    Client().call(route,status=401);viewer.call(route,status=403);admin.call(route+'?file=/etc/shadow&chain=INPUT',status=400)
    with admin.opener.open(BASE+route,timeout=20) as response:
        assert response.status==200 and response.headers.get('Cache-Control')=='no-store'
        raw=response.read(32769);assert len(raw)<32768;result=json.loads(raw)
    assert result['available'] and result['readOnly'] and not result['manageable'] and result['scope']=='native-host' and result['observedUfwVersion']==expected_ufw_version()
    assert result['effectiveState']=='not-inspected' and result['capabilities']==dict(frameworkWrite=False,icmpWrite=False,sctpWrite=False) and result['issues']==[]
    assert [f['status'] for f in result['files']]==['verified-stock']*4 and [len(f['rows']) for f in result['files']]==[24,65,7,6]
    rows=[r for f in result['files'] for r in f['rows']];assert len({r['stockId'] for r in rows})==102
    assert all(r['immutable'] and not r['manageable'] and r['ufwNumber'] is None and r['effectiveState']=='not-inspected' for r in rows)
    assert snapshot()==baseline and state()==before and not JOURNAL.exists() and not DISABLED.exists()
    # Validate direct installed helper path with a strict process trace. The
    # only accepted child process per complete observation is dpkg metadata.
    spec=importlib.util.spec_from_file_location('wf_native_p5a0_agent','/usr/local/libexec/wallforge-agent.py');module=importlib.util.module_from_spec(spec)
    old=sys.dont_write_bytecode;sys.dont_write_bytecode=True
    try:spec.loader.exec_module(module)
    finally:sys.dont_write_bytecode=old
    actual_popen=module.subprocess.Popen;calls=[]
    def traced(argv,*args,**kwargs):
        assert tuple(argv)==module.P5A_VERSION_ARGV,('disallowed P5A child',argv)
        calls.append(tuple(argv));return actual_popen(argv,*args,**kwargs)
    def observe(expected=None):
        calls.clear()
        with mock.patch.object(module.subprocess,'Popen',side_effect=traced):observed=module.p5a_framework_inventory('native-host')
        assert calls==[module.P5A_VERSION_ARGV]*2
        if expected is not None:assert observed==expected
        return observed
    def no_rows(value):assert not value['available'] and value['effectiveState']=='not-inspected' and all(not f['rows'] for f in value['files'])
    observe(result)
    with tempfile.TemporaryDirectory(prefix='wf-p5a0-fixture-',dir='/root') as temp:
        root=pathlib.Path(temp);left=root/'installed';right=root/'shipped';left.mkdir();right.mkdir()
        for dest in (left,right):
            for name in names:(dest/name).write_bytes((shipped/name).read_bytes());(dest/name).chmod(0o600)
        original_open=module.trusted_profile_directory
        def fixture_open(parts):
            assert parts in module.P5A_DIRECTORIES
            return original_open(tuple((left if parts==module.P5A_DIRECTORIES[0] else right).relative_to('/').parts))
        with mock.patch.object(module,'trusted_profile_directory',side_effect=fixture_open):
            observe(result)
            target=left/'before.rules';original=target.read_bytes();other=right/'before.rules';secret=b'CUSTOM-FIXTURE-ONLY-DO-NOT-RETURN'
            target.write_bytes(original+secret);opaque=observe();no_rows(opaque);assert opaque['files'][0]['status']=='external-unparsed' and secret.decode() not in json.dumps(opaque)
            other.write_bytes(original+secret);opaque=observe();no_rows(opaque);assert opaque['files'][0]['status']=='external-unparsed'  # identical custom bytes are still not stock
            other.write_bytes(original);target.write_bytes(b'x'*(16384+1));oversize=observe();no_rows(oversize);assert oversize['files'][0]['status']=='unavailable'
            target.unlink();target.symlink_to(other);linked=observe();no_rows(linked);assert linked['files'][0]['status']=='unavailable';target.unlink()
            os.link(other,target);linked=observe();no_rows(linked);assert linked['files'][0]['status']=='unavailable';target.unlink()
            os.mkfifo(target);fifo=observe();no_rows(fifo);assert fifo['files'][0]['status']=='unavailable';target.unlink()
            target.write_bytes(original);target.chmod(0o666);untrusted=observe();no_rows(untrusted);assert untrusted['files'][0]['status']=='unavailable';target.chmod(0o600)
            os.chown(target,1000,1000);untrusted=observe();no_rows(untrusted);assert untrusted['files'][0]['status']=='unavailable';os.chown(target,0,0)
            observe(result)
            original_observe=module.p5a_observation;attempt=[0]
            def drift(budget):
                value=original_observe(budget);attempt[0]+=1
                if attempt[0]==1:target.write_bytes(original+secret)
                return value
            with mock.patch.object(module,'p5a_observation',side_effect=drift):
                raced=observe();no_rows(raced);assert raced['issues']==['framework-observation-unstable']
            assert attempt==[2];target.write_bytes(original)
        alias=root/'parent-link';alias.symlink_to(left,target_is_directory=True)
        def untrusted_parent(parts):
            assert parts in module.P5A_DIRECTORIES
            return original_open(tuple((alias if parts==module.P5A_DIRECTORIES[0] else right).relative_to('/').parts))
        with mock.patch.object(module,'trusted_profile_directory',side_effect=untrusted_parent):
            unavailable=observe();no_rows(unavailable);assert all(f['status']=='unavailable' for f in unavailable['files'])
    assert state()==before and snapshot()==baseline and not JOURNAL.exists() and not DISABLED.exists()
    evidence('actual installed P5A0 static stock provenance 102 immutable rows, no-store/RBAC/query, pinned paired file fault/drift/oversize/path/owner trace only two fixed dpkg metadata children per read, exact bytes/mode/owner/live/module state unchanged; no kernel or framework write')


def application_profiles_acceptance(admin,viewer,baseline):
    # Explicit disposable native fixture: product GET itself may not write
    # profiles, rule files, live firewall, desired state, or pending journal.
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1'
    import tempfile
    route='/api/host/firewall/application-profiles'
    directory=pathlib.Path('/etc/ufw/applications.d')
    def live():
        return [system('iptables','-S').stdout,system('ip6tables','-S').stdout]
    def config():
        return [pathlib.Path(n).read_bytes() for n in ('/etc/default/ufw','/etc/ufw/ufw.conf','/etc/ufw/sysctl.conf')]
    def body(name,ports):
        return f'[{name}]\ntitle=Native fixture\ndescription=Safe synthetic fixture\nports={ports}\n'.encode()
    original_live=live();original_config=config()
    # A1 qualifies only an exact trusted local files NSS source. Ubuntu may
    # ship db files; exercise that honest unavailable state and a temporary
    # files-only disposable fixture, restoring the exact original bytes.
    nss=pathlib.Path('/etc/nsswitch.conf');original_nss=nss.read_bytes()
    original_services=pathlib.Path('/etc/services').read_bytes()
    def nss_config(value):
        raw,count=re.subn(rb'(?m)^[ \t]*services[ \t]*:[^\r\n]*',b'services: '+value,original_nss)
        assert count==1
        return raw
    initial=admin.call(route)
    assert initial['readOnly'] and not initial['manageable'] and initial['observedUfwVersion']==expected_ufw_version()
    viewer.call(route,status=403);Client().call(route,status=401)
    admin.call(route+'?name=all&path=/etc/shadow',status=400)
    files={
        'wf-a1-safe':body('WF A1 Safe','18080/tcp|18082:18084/udp'),
        'wf-a1-protected':body('WF A1 Protected','22/tcp'),
        'wf-a1-broad':body('WF A1 Broad','any'),
        'wf-a1-named':body('WF A1 Named','http/tcp'),
        'wf-a1-implicit':body('WF A1 Implicit','18090'),
        'wf-a1-inherited':b'[DEFAULT]\ntitle=Inherited\ndescription=Inherited\nports=18091/tcp\n[WF A1 Inherited]\n',
        'wf-a1-duplicate-a':body('WF A1 Duplicate','18093/tcp'),
        'wf-a1-duplicate-z':body('WF A1 Duplicate','18094/udp'),
        'wf-a1-alias':body('www','18096/tcp'),
    }
    paths=[directory/name for name in files]
    hostile=directory/'wf-a1-hostile-link'
    malformed=directory/'wf-a1-malformed'
    browser_gate_enabled=os.environ.get('WALLFORGE_A1_BROWSER_GATE')=='1'
    root_login_count=Client.login_posts
    browser_phases=[]
    def fresh_login_window(label,verify):
        # Same loopback IP for root Client and the scoped browser relay.
        # Root fixture is synchronous and the runner has no relay-ready marker
        # yet (or has already removed it). No product rate/rollback deadline
        # changes. Wait a complete fixed minute plus monotonic safety margin.
        assert Client.login_posts==root_login_count and not JOURNAL.exists() and not DISABLED.exists()
        verify();start=time.monotonic();deadline=start+61
        while time.monotonic()<deadline:time.sleep(max(0,deadline-time.monotonic()))
        assert time.monotonic()-start>=61
        assert Client.login_posts==root_login_count and not JOURNAL.exists() and not DISABLED.exists()
        verify();evidence('A1 '+label+' login window elapsed with exact idle preimage and no root login')
    if browser_gate_enabled:assert root_login_count==3

    def profile_browser_gate(phase):
        """Root-only disposable rendezvous. UI reads; only this fixture may
        create the optional ordinary pending test transaction. The runner
        never edits its relay while a pending transaction exists."""
        if not browser_gate_enabled:return
        assert Client.login_posts==root_login_count
        import stat
        assert phase in ('db-nss','qualified','untrusted','pending')
        gate=pathlib.Path('/var/tmp/wf-a1-browser-gate-'+phase)
        gate.mkdir(mode=0o700)
        def send(name,value):
            tmp=gate/(name+'.tmp');tmp.write_text(value+'\n');tmp.replace(gate/name)
        def receive(name,timeout):
            path=gate/name;wait_for(path.is_file,timeout)
            info=path.lstat();assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_size<=32
            return path.read_text().strip()
        assert snapshot()==baseline and live()==original_live and config()==original_config and not JOURNAL.exists() and not DISABLED.exists()
        nss_before=nss.read_bytes();services_before=pathlib.Path('/etc/services').read_bytes()
        profiles_before={path:path.read_bytes() for path in paths}
        malformed_before=malformed.read_bytes() if malformed.exists() else None
        hostile_before=os.readlink(hostile) if hostile.is_symlink() else None
        def verify_idle():
            assert snapshot()==baseline and live()==original_live and config()==original_config
            assert not JOURNAL.exists() and not DISABLED.exists()
            assert nss.read_bytes()==nss_before and pathlib.Path('/etc/services').read_bytes()==services_before
            assert all(p.read_bytes()==raw for p,raw in profiles_before.items())
            assert (malformed.read_bytes() if malformed.exists() else None)==malformed_before
            assert (os.readlink(hostile) if hostile.is_symlink() else None)==hostile_before
        try:
            if phase=='db-nss':fresh_login_window('before browser phases',verify_idle)
            if phase!='pending':
                send('ready','READY')
                assert receive('done',600)=='PASS',f'Installed native A1 {phase} browser did not pass'
            else:
                # The relay is provisioned first, then root alone starts an
                # ordinary Safe Apply transaction with that exact preimage.
                send('ready','RELAY')
                assert receive('relay-ready',120)=='READY'
                assert not JOURNAL.exists() and not DISABLED.exists()
                relay_snapshot=snapshot();relay_live=live()
                cid=begin(admin,rule(18081))
                journal_bytes=JOURNAL.read_bytes();pending_snapshot=snapshot();pending_live=live()
                browser_ok=False
                try:
                    send('ready','READY')
                    browser_ok=receive('browser-done',55)=='PASS'
                    assert JOURNAL.exists() and JOURNAL.read_bytes()==journal_bytes
                    assert snapshot()==pending_snapshot and live()==pending_live
                finally:
                    if JOURNAL.exists():admin.change('rollback',cid)
                    assert snapshot()==relay_snapshot and live()==relay_live and not JOURNAL.exists() and not DISABLED.exists()
                    send('no-pending','READY')
                assert receive('done',150)=='PASS' and browser_ok,'Installed native A1 pending browser did not pass'
            assert snapshot()==baseline and live()==original_live and config()==original_config and not JOURNAL.exists() and not DISABLED.exists()
            assert nss.read_bytes()==nss_before and pathlib.Path('/etc/services').read_bytes()==services_before
            assert all(p.read_bytes()==raw for p,raw in profiles_before.items())
            assert (malformed.read_bytes() if malformed.exists() else None)==malformed_before
            assert (os.readlink(hostile) if hostile.is_symlink() else None)==hostile_before
            assert Client.login_posts==root_login_count
            browser_phases.append(phase)
            evidence('mandatory installed A1 browser '+phase+' phase passed with exact native no-write proof')
        finally:
            for marker in ('ready','relay-ready','browser-done','no-pending','done'):
                (gate/marker).unlink(missing_ok=True)
                (gate/(marker+'.tmp')).unlink(missing_ok=True)
            gate.rmdir()

    assert all(not x.exists() and not x.is_symlink() for x in paths+[hostile,malformed])
    try:
        for name,raw in files.items():
            path=directory/name;path.write_bytes(raw);path.chmod(0o644)
        nss.write_bytes(nss_config(b'db files'))
        unqualified_services=admin.call(route)
        assert not unqualified_services['available'] and unqualified_services['serviceSourceSha256'] is None
        assert 'service-nss-unqualified' in unqualified_services['issues']
        assert all(not r['available'] for r in unqualified_services['items'])
        assert nss.read_bytes()==nss_config(b'db files') and snapshot()==baseline and live()==original_live
        profile_browser_gate('db-nss')
        nss.write_bytes(nss_config(b'files'))
        assert 'www' in [name for line in pathlib.Path('/etc/services').read_text().splitlines() for name in line.split('#',1)[0].split()[2:]]
        observed=admin.call(route)
        print(json.dumps(dict(profileCatalogue=observed)),flush=True)
        assert observed['readOnly'] and observed['available'] and observed['catalogSha256'] and observed['serviceSourceSha256']
        assert all(not r['manageable'] and r['activeRuleStatus']=='not-inspected' for r in observed['items'])
        def row(name,result=observed):return next(r for r in result['items'] if r['name']==name)
        safe=row('WF A1 Safe')
        assert safe['available'] and safe['numericExpansion']==[
            dict(protocol='tcp',ports=[[18080,18080]],implicitProtocol=False),
            dict(protocol='udp',ports=[[18082,18084]],implicitProtocol=False)]
        assert safe['sourceSha256']==hashlib.sha256(files['wf-a1-safe']).hexdigest()
        for name,reason in (('WF A1 Protected','protected-port'),('WF A1 Broad','broad-ports'),
                            ('WF A1 Named','named-or-unsupported-port'),('WF A1 Implicit','implicit-protocol'),
                            ('WF A1 Inherited','inherited-defaults'),('WF A1 Duplicate','duplicate-profile-name'),('www','named-service-collision')):
            assert not row(name)['available'] and reason in row(name)['reasons'],row(name)
        # Compare actual installed UFW fixed list/info, using dry-run so
        # vendor dispatch does not write /run/ufw.lock or invoke initcaps.
        listed=system('ufw','--dry-run','app','list').stdout
        info=system('ufw','--dry-run','app','info','WF A1 Safe').stdout
        assert 'WF A1 Safe' in listed and '18080/tcp' in info and '18082:18084/udp' in info
        assert admin.call(route)==observed
        assert snapshot()==baseline and live()==original_live and config()==original_config and not JOURNAL.exists() and not DISABLED.exists()
        assert all((directory/n).read_bytes()==raw for n,raw in files.items()) and nss.read_bytes()==nss_config(b'files')
        profile_browser_gate('qualified')
        # A profile-definition drift changes the digest, but no rule is ever
        # implicitly updated or added.
        (directory/'wf-a1-safe').write_bytes(body('WF A1 Safe','5443/tcp'))
        changed=admin.call(route)
        assert changed['catalogSha256']!=observed['catalogSha256']
        assert not row('WF A1 Safe',changed)['available'] and 'protected-port' in row('WF A1 Safe',changed)['reasons']
        assert snapshot()==baseline and live()==original_live
        (directory/'wf-a1-safe').write_bytes(files['wf-a1-safe'])
        assert admin.call(route)==observed
        # Root fixture installs only a synthetic outside target and symlink;
        # product must refuse to read it, and an ambiguous malformed file
        # must not leave otherwise valid rows falsely qualified.
        with tempfile.TemporaryDirectory(prefix='wf-a1-profile-fixture-') as temp:
            outside=pathlib.Path(temp)/'outside';outside.write_bytes(body('WF A1 Outside','18095/tcp'))
            hostile.symlink_to(outside)
            malformed.write_bytes(b'[malformed')
            def verify_private_tmp_target():
                # Exact disposable fixture target exists in root, but native
                # API's PrivateTmp mount namespace hides the /tmp target.
                # UFW's mandatory _do_checks follows the non-hidden symlink
                # before its lenient profile parser and fails closed there.
                assert outside.is_file() and hostile.is_symlink() and hostile.is_file()
                assert system('systemctl','show','wallforge-api.service','-p','PrivateTmp','--value').stdout.strip() in ('yes','true')
                pid=system('systemctl','show','wallforge-api.service','-p','MainPID','--value').stdout.strip()
                assert pid.isdecimal() and int(pid)>1
                assert os.readlink('/proc/self/ns/mnt')!=os.readlink('/proc/'+pid+'/ns/mnt')
                argv=('/usr/bin/nsenter','--target',pid,'--mount','--','/usr/bin/test')
                assert system(*argv,'-L',str(hostile),check=False).returncode==0
                assert system(*argv,'-e',str(hostile),check=False).returncode==1
                assert system(*argv,'-e',str(outside),check=False).returncode==1
                assert system('systemctl','show','wallforge-api.service','-p','MainPID','--value').stdout.strip()==pid
                return pid  # Retain only in fixture memory; never print PID.
            try:
                uncertain=admin.call(route)
                assert not uncertain['available'] and uncertain['catalogSha256'] is None
                assert not any(r['name']=='WF A1 Outside' for r in uncertain['items'])
                assert all(not r['available'] and not r['manageable'] for r in uncertain['items'])
                assert 'untrusted-or-unreadable-file' in uncertain['issues'] and 'malformed-file' in uncertain['issues']
                if browser_gate_enabled:
                    before_api_pid=verify_private_tmp_target()
                    evidence('A1 root target visible, actual PrivateTmp API namespace target inaccessible before untrusted browser')
                profile_browser_gate('untrusted')
                if browser_gate_enabled:
                    assert verify_private_tmp_target()==before_api_pid,'A1 API process changed during untrusted browser phase'
                    evidence('A1 same API process and root/API private target condition after untrusted browser')
            finally:hostile.unlink();malformed.unlink()
        assert admin.call(route)==observed
        profile_browser_gate('pending')
        # Read-only inventory while an ordinary pending mutation exists must
        # not change the journal or rule/live postimage. Respect D1's explicit
        # refresh cooldown before creating (not while holding) the pending change.
        time.sleep(3.1)
        cid=begin(admin,rule(18081))
        pending_bytes=JOURNAL.read_bytes();pending_snapshot=snapshot();pending_live=live()
        admin.call(route)
        # D1 config-only while pending avoids the UFW advisory runtime lock.
        details=admin.call('/api/host/firewall/status-details')
        assert details['configurationStatus']=='known' and details['observedManagedStatus']=='unknown' and details['agreement']=='unknown' and details['issues']==['pending-change-observation-deferred']
        framework=admin.call('/api/host/firewall/framework-provenance')
        assert framework['available'] and framework['effectiveState']=='not-inspected' and sum(len(f['rows']) for f in framework['files'])==102 and not any(framework['capabilities'].values())
        assert JOURNAL.read_bytes()==pending_bytes and snapshot()==pending_snapshot and live()==pending_live
        admin.change('rollback',cid)
        assert snapshot()==baseline and live()==original_live
        evidence('installed native read-only UFW application profile catalogue, actual list/info and numeric expansion, protected/broad/named/implicit/duplicate/inherited refused, malformed/symlink/drift fail closed; no profile/rule/kernel/config/pending mutation')
        evidence('P5A0 actual pending read preserved exact journal and postimage, no UFW runtime lock')
    finally:
        for path in paths+[hostile,malformed]:
            if path.exists() or path.is_symlink():path.unlink()
        nss.write_bytes(original_nss)  # Fixture-only; product never writes NSS.
    assert nss.read_bytes()==original_nss and admin.call(route)==initial
    assert snapshot()==baseline and live()==original_live and config()==original_config and not JOURNAL.exists() and not DISABLED.exists()
    if browser_gate_enabled:
        assert browser_phases==['db-nss','qualified','untrusted','pending'] and Client.login_posts==root_login_count
        # All five browser login POSTs are asserted inside the four phase scripts.
        # This second full window is AFTER pending rollback, relay cleanup and
        # original profile/NSS restoration, before later native phase logins.
        def verify_restored_idle():
            assert snapshot()==baseline and live()==original_live and config()==original_config
            assert not JOURNAL.exists() and not DISABLED.exists() and nss.read_bytes()==original_nss
            assert pathlib.Path('/etc/services').read_bytes()==original_services
            assert all(not x.exists() and not x.is_symlink() for x in paths+[hostile,malformed])
        fresh_login_window('after browser phases and cleanup',verify_restored_idle)


def single_profile_rule_acceptance(admin,baseline,admin_password):
    """Actual API, native one-family tuple/tag/order, packets and durable recovery;
    fixture changes only disposable profile/NSS files, never product topology."""
    import select
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and os.geteuid()==0
    route='/api/host/firewall/application-profiles';profile=pathlib.Path('/etc/ufw/applications.d/wf-a2-native')
    nss=pathlib.Path('/etc/nsswitch.conf');original_nss=nss.read_bytes()
    assert not profile.exists() and not profile.is_symlink()
    raw=b'[WF A2 Native TCP]\ntitle=Test\ndescription=VM only\nports=18080/tcp\n[WF A2 Native UDP]\ntitle=Test\ndescription=VM only\nports=18080/udp\n[WF A2 Native Group]\ntitle=Test\ndescription=VM only\nports=18080/tcp|18081/udp\n'
    def live():return [system('iptables','-S').stdout,system('ip6tables','-S').stdout]
    original_live=live();servers=[]
    def typed(f,proto,action='allow'):
        name='WF A2 Native '+proto.upper();cat=admin.call(route)
        row=next(x for x in cat['items'] if x['name']==name)
        assert row['available']
        return dict(rule(18080,f,action),protocol=proto,applicationProfile=name,profileDefinitionSha256=row['definitionSha256'],profileSourceSha256=row['sourceSha256'])
    def row(r,enabled=True):
        inv=admin.call('/api/host/firewall/rules')
        item=next(x for x in inv['rules'] if x['rule']==r and x['enabled']==enabled)
        assert item['manageable'],item
        return item
    def edit(r,op,new=None):
        inv=admin.call('/api/host/firewall/rules')
        item=next(x for x in inv['rules'] if x['rule']==r and x['enabled']==(op!='rule-enable' and op!='rule-discard'))
        assert item['manageable'],item
        return admin.call(PREFIX+'preview',dict(operation=op,index=item['position'],rule=new,snapshot=inv['snapshot'],identity=item['identity']))['changeId']
    def kernel(r):
        f=r['family'];table='ip6tables' if f==6 else 'iptables';chain='ufw6-user-input' if f==6 else 'ufw-user-input'
        tag="'dapp_"+r['applicationProfile'].replace(' ','%20')+"'"
        args=[table,'-C',chain,'-p',r['protocol'],'-s',r['source'],'-d',r['destination'],'--dport','18080','-m','comment','--comment',tag,'-j',{'allow':'ACCEPT','deny':'DROP','reject':'REJECT'}[r['action']]]
        if r['action']=='reject' and r['protocol']=='tcp':args+=['--reject-with','tcp-reset']
        checked=system(*args,check=False);assert checked.returncode==0,(args,checked.stderr)
        file=RULEFILES[f==6].read_text();assert file.count(' '+r['applicationProfile'].replace(' ','%20')+' - in')==1
        assert sum('dapp_'+r['applicationProfile'].replace(' ','%20') in line for line in live()[f==6].splitlines())==1
    udp_server="import socket,sys;s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM);s.bind((sys.argv[2],int(sys.argv[3])));print('ready',flush=True)\nwhile True:\n d,a=s.recvfrom(1024);s.sendto(d,a)"
    udp_client="import socket,sys;s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM);s.settimeout(2);s.sendto(b'wf-a2',(sys.argv[2],int(sys.argv[3])));assert s.recv(64)==b'wf-a2'"
    def packet(f,proto,port=18080,expected=True):
        if proto=='tcp':assert probe(f,port)==expected,(f,proto,port,expected)
        else:
            addr='198.18.0.1' if f==4 else '2001:db8:31::1'
            result=system('ip','netns','exec','wf-peer','python3','-c',udp_client,str(int(socket.AF_INET if f==4 else socket.AF_INET6)),addr,str(port),check=False)
            if result.returncode:assert 'TimeoutError' in result.stderr or 'ConnectionRefusedError' in result.stderr,(result.returncode,result.stderr)
            assert (result.returncode==0)==expected,(f,proto,port,expected,result.stderr)
    try:
        profile.write_bytes(raw);profile.chmod(0o644)
        edited,count=re.subn(rb'(?m)^[ \t]*services[ \t]*:[^\r\n]*',b'services: files',original_nss);assert count==1;nss.write_bytes(edited)
        for f,addr in ((4,'198.18.0.1'),(6,'2001:db8:31::1')):
            for port in (18080,18081):
                server=subprocess.Popen(['python3','-u','-c',udp_server,str(int(socket.AF_INET if f==4 else socket.AF_INET6)),addr,str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);servers.append(server)
                udp_fixture_ready(server,'A2 UDP fixture readiness')
        caps=admin.call('/api/host/firewall/rules')['ruleCapabilities']['applicationProfileSelectors']
        print(json.dumps(dict(profileRuleDiscovery=caps,stockLive=observe_route_stock_live())),flush=True)
        assert caps['available'] and caps['catalogSha256']==admin.call(route)['catalogSha256'],caps
        for f in (4,6):
            for proto in ('tcp','udp'):
                r=typed(f,proto);packet(f,proto,expected=False)
                for invalid in (dict(r,profileDefinitionSha256='0'*64),dict(r,profileSourceSha256='0'*64),
                                dict(r,logMode='none',comment=None),dict(r,logMode='log',comment='No profile annotations')):
                    admin.preview(invalid,status=409)
                    assert snapshot()==baseline and live()==original_live and not JOURNAL.exists()
                cid=begin(admin,r);kernel(r);packet(f,proto);assert row(r)['rule']==r;admin.change('confirm',cid)
                # An adjacent same-family numeric rule makes replacement non-tail.
                adjacent=dict(rule(18081,f),protocol=proto);cid=begin(admin,adjacent);admin.change('confirm',cid)
                packet(f,proto,18081);before=snapshot();before_live=live();position=row(r)['position']
                changed=dict(r,action='deny' if f==4 else 'reject');cid=edit(r,'update',changed);admin.change('apply',cid)
                kernel(changed);assert row(changed)['position']==position;packet(f,proto,expected=False);packet(f,proto,18081)
                admin.change('rollback',cid);assert snapshot()==before and live()==before_live;kernel(r);packet(f,proto)
                cid=edit(r,'rule-disable');admin.change('apply',cid);admin.change('confirm',cid);disabled=DISABLED.read_bytes();row(r,False);packet(f,proto,expected=False)
                cid=edit(r,'rule-enable');admin.change('apply',cid);kernel(r);packet(f,proto);admin.change('rollback',cid)
                assert DISABLED.read_bytes()==disabled;packet(f,proto,expected=False)
                cid=edit(r,'rule-enable');admin.change('apply',cid);admin.change('confirm',cid);assert not DISABLED.exists();assert row(r)['position']==position
                assert snapshot()==before and live()==before_live
                cid=edit(adjacent,'delete');admin.change('apply',cid);admin.change('confirm',cid)
                cid=edit(r,'delete');admin.change('apply',cid);admin.change('confirm',cid);packet(f,proto,expected=False)
                assert snapshot()==baseline and live()==original_live
        # Prior native four-family/protocol cases have already qualified the kernel tag
        # and loaded ordinary required match modules; now exact browser baseline.
        # The installed browser owns only its normal authorized rule transactions;
        # root fixture owns trusted files, existing peer/listeners and pause.
        if os.environ.get('WALLFORGE_A2_BROWSER_GATE')=='1':
            import stat
            gate=pathlib.Path('/var/tmp/wf-a2-browser-gate');gate.mkdir(mode=0o700)
            ready_file=gate/'ready';done_file=gate/'done'
            before_state=status_details_native_state()
            services_before=pathlib.Path('/etc/services').read_bytes()
            default_routes=[system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]
            forwarding={str(p):p.read_text() for f in (4,6) for p in pathlib.Path(f'/proc/sys/net/ipv{f}/conf').glob('*/forwarding')}
            assert snapshot()==baseline and live()==original_live and not JOURNAL.exists() and not DISABLED.exists()
            try:
                tmp=gate/'ready.tmp';tmp.write_text('READY\n');tmp.replace(ready_file)
                wait_for(done_file.is_file,600) # Fixture coordination only; original independent 90s rollback remains.
                info=done_file.lstat();assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_size<=16
                assert done_file.read_text()=='PASS\n','Installed native A2 browser gate did not pass'
                assert snapshot()==baseline and live()==original_live and status_details_native_state()==before_state
                assert profile.read_bytes()==raw and nss.read_bytes()==edited and pathlib.Path('/etc/services').read_bytes()==services_before
                assert [system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]==default_routes
                assert {str(p):p.read_text() for f in (4,6) for p in pathlib.Path(f'/proc/sys/net/ipv{f}/conf').glob('*/forwarding')}==forwarding
                assert not JOURNAL.exists() and not DISABLED.exists()
                evidence('mandatory installed A2 browser gate exact trusted definition, native tag/packet/desired lifecycle and restored baseline')
            finally:
                for name in ('ready','ready.tmp','done','done.tmp'):(gate/name).unlink(missing_ok=True)
                gate.rmdir()
        # Separate root test stage after potentially lengthy independent browser;
        # explicit fresh PAM login, not a shortened or relaxed session timer.
        admin.login('wf-safe-admin','admin',admin_password)
        # Independently qualified native annotations and profiles may not
        # coexist in this phase; neither guard may authorize the other's reload.
        r=typed(4,'tcp')
        annotation=dict(rule(18081),logMode='log',comment='A2 incompatibility')
        cid=begin(admin,annotation);admin.change('confirm',cid)
        annotation_files=snapshot();annotation_live=live()
        cap=admin.call('/api/host/firewall/rules')['ruleCapabilities']
        assert not cap['applicationProfileSelectors']['available'] and cap['annotationSelectors']['available']
        admin.preview(r,status=409)
        assert snapshot()==annotation_files and live()==annotation_live and not JOURNAL.exists()
        cid=edit(annotation,'delete');admin.change('apply',cid);admin.change('confirm',cid)
        assert snapshot()==baseline and live()==original_live
        cid=begin(admin,r);admin.change('confirm',cid);kernel(r)
        profile_files=snapshot();profile_live=live()
        cap=admin.call('/api/host/firewall/rules')['ruleCapabilities']
        assert cap['applicationProfileSelectors']['available'] and not cap['annotationSelectors']['available'] and not cap['routeSelectors']['available']
        admin.preview(annotation,status=409)
        assert snapshot()==profile_files and live()==profile_live and not JOURNAL.exists()
        cid=edit(r,'delete');admin.change('apply',cid);admin.change('confirm',cid)
        assert snapshot()==baseline and live()==original_live
        evidence('actual native A2/P2C bidirectional mixed active rule rejection with exact unchanged preimages and unavailable incompatible capability')
        # Inactive desired definitions may coexist, but cannot be enabled
        # or discarded while the incompatible active mode is present.
        for saved,active in ((r,annotation),(annotation,r)):
            cid=begin(admin,saved);admin.change('confirm',cid)
            cid=edit(saved,'rule-disable');admin.change('apply',cid);admin.change('confirm',cid)
            desired_before=json.loads(DISABLED.read_bytes())
            assert len(desired_before['disabled'])==1 and desired_before['disabled'][0]['rule']==saved
            cid=begin(admin,active);admin.change('confirm',cid)
            # Both rules are IPv4; create appends after all existing rules
            # of that family, including the disabled row. Its fingerprint
            # rebinds but its identity, rule and logical position stay exact.
            desired=DISABLED.read_bytes();desired_mixed=json.loads(desired)
            assert desired_mixed['version']==desired_before['version']==1
            assert desired_mixed['activeFingerprint']!=desired_before['activeFingerprint']
            assert len(desired_mixed['disabled'])==1
            for key in ('id','rule'):
                assert desired_mixed['disabled'][0][key]==desired_before['disabled'][0][key]
            inv=admin.call('/api/host/firewall/rules')
            disabled=next(x for x in inv['rules'] if x['rule']==saved and not x['enabled'])
            assert not disabled['manageable']
            assert desired_mixed['disabled'][0]['position']==desired_before['disabled'][0]['position']==disabled['logicalPosition']
            opposite=next(x for x in inv['rules'] if x['rule']==active and x['enabled'])
            assert opposite['logicalPosition']==disabled['logicalPosition']+1
            mixed_files=snapshot();mixed_live=live()
            for op in ('rule-enable','rule-discard'):
                admin.call(PREFIX+'preview',dict(operation=op,index=None,rule=None,snapshot=inv['snapshot'],identity=disabled['identity']),status=409)
                assert snapshot()==mixed_files and live()==mixed_live and DISABLED.read_bytes()==desired and not JOURNAL.exists()
            cid=edit(active,'delete');admin.change('apply',cid);admin.change('confirm',cid)
            cid=edit(saved,'rule-enable');admin.change('apply',cid);admin.change('confirm',cid)
            cid=edit(saved,'delete');admin.change('apply',cid);admin.change('confirm',cid)
            assert snapshot()==baseline and live()==original_live and not JOURNAL.exists() and not DISABLED.exists()
        evidence('actual native disabled desired profile/annotation coexist safely read-only during opposite active mode; exact desired preservation and eventual qualified restore')
        # Cross-axis external persisted drift during each guarded transaction.
        # Only the disposable root fixture creates/removes the external record;
        # the product must restore durable preimage and retain live drift +
        # sticky journal even if the historical pending afterimage returns.
        for opposite in ('annotation','profile'):
            own=r if opposite=='annotation' else annotation
            cid=begin(admin,own);old_after_files=[p.read_bytes() for p in RULEFILES];old_after_live=live()
            if opposite=='annotation':
                system('ufw','allow','in','proto','tcp','from','198.18.0.2/32','to','198.18.0.1/32','port','18081','comment','A2 external annotation')
                external_args=['ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18081','-j','ACCEPT']
                marker_name='unexpectedAnnotationDrift'
            else:
                system('ufw','allow','in','from','198.18.0.2/32','to','198.18.0.1/32','app','WF A2 Native TCP')
                tag="'dapp_WF%20A2%20Native%20TCP'"
                external_args=['ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18080','-m','comment','--comment',tag,'-j','ACCEPT']
                marker_name='unexpectedProfileDrift'
            mixed_live=live();assert mixed_live!=old_after_live
            for attempt in (1,2):
                admin.change('rollback',cid,status=409)
                marker=json.loads(JOURNAL.read_text())
                assert marker[marker_name] and marker['profileRecoveryOnly']
                assert snapshot()==baseline and live()==mixed_live
            # Explicit root fixture restores historical afterimage only. This
            # does not authorize confirmation or an automatic reload.
            system('iptables','-D',*external_args)
            assert live()==old_after_live
            for path,data in zip(RULEFILES,old_after_files):path.write_bytes(data)
            assert [p.read_bytes() for p in RULEFILES]==old_after_files
            deadline=json.loads(JOURNAL.read_text())['deadline'];assert time.monotonic()<deadline
            error=admin.change('confirm',cid,status=409)
            assert error['error']=='Application profile recovery required; confirmation refused while journal is retained.',error
            assert time.monotonic()<deadline and JOURNAL.exists()
            admin.change('rollback',cid,status=409)
            assert snapshot()==baseline and live()==old_after_live and JOURNAL.exists()
            # Root fixture performs explicit console remediation to exact
            # bound preimage; only then may agent clear journal.
            system('ufw','reload');assert live()==original_live and snapshot()==baseline
            admin.change('rollback',cid)
            assert not JOURNAL.exists() and not DISABLED.exists() and snapshot()==baseline and live()==original_live
        evidence('actual native cross profile/annotation guarded pending external drift: sticky durable-only restoration, old afterimage confirmation/automatic reload refused, exact console preimage required')
        r=typed(4,'tcp');cid=admin.preview(r)['changeId'];profile.write_bytes(raw.replace(b'18080/tcp',b'18082/tcp',1))
        admin.change('apply',cid,status=409);assert not JOURNAL.exists() and snapshot()==baseline and live()==original_live
        profile.write_bytes(raw);cid=begin(admin,r);kernel(r);pending_live=live();profile.write_bytes(raw.replace(b'18080/tcp',b'18082/tcp',1))
        admin.change('rollback',cid,status=409);assert snapshot()==baseline and live()==pending_live and json.loads(JOURNAL.read_text())['profileRecoveryOnly']
        profile.write_bytes(raw);admin.change('confirm',cid,status=409);assert JOURNAL.exists()
        admin.change('rollback',cid);assert not JOURNAL.exists() and snapshot()==baseline and live()==original_live
        # Any ordinary change with an active profile requires the same reload proof.
        cid=begin(admin,r);admin.change('confirm',cid);base_with_profile=snapshot();guarded_live=live()
        cid=begin(admin,rule(18081));after=live();profile.write_bytes(raw.replace(b'18080/tcp',b'18082/tcp',1))
        admin.change('rollback',cid,status=409);assert snapshot()==base_with_profile and live()==after and JOURNAL.exists()
        profile.write_bytes(raw);admin.change('confirm',cid,status=409);admin.change('rollback',cid)
        assert snapshot()==base_with_profile and live()==guarded_live;kernel(r)
        cid=edit(r,'delete');admin.change('apply',cid);admin.change('confirm',cid)
        # Initially unguarded ordinary pending: external persisted app insertion
        # and a separate live-only tag may not trigger a destructive reload.
        # Only disposable operator fixture actions below mutate the external
        # record and perform explicit console remediation; product never does.
        for persisted in (True,False):
            cid=begin(admin,rule(18081));old_after_files=[p.read_bytes() for p in RULEFILES];old_after_live=live()
            tag="'dapp_WF%20A2%20Native%20TCP'"
            args=['ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18080','-m','comment','--comment',tag,'-j','ACCEPT']
            if persisted:system('ufw','allow','in','from','198.18.0.2/32','to','198.18.0.1/32','app','WF A2 Native TCP')
            else:system('iptables','-A',*args)
            drift=live();assert drift!=old_after_live
            for attempt in (1,2):
                admin.change('rollback',cid,status=409)
                marker=json.loads(JOURNAL.read_text());assert marker['unexpectedProfileDrift'] and marker['profileRecoveryOnly']
                assert snapshot()==baseline and live()==drift
            # Return the exact pending afterimage, but sticky recovery-only
            # must prohibit confirm within the original deadline.
            system('iptables','-D',*args)
            assert live()==old_after_live
            for path,data in zip(RULEFILES,old_after_files):path.write_bytes(data)
            assert [p.read_bytes() for p in RULEFILES]==old_after_files
            deadline=json.loads(JOURNAL.read_text())['deadline']
            assert time.monotonic()<deadline,'Sticky confirm test must precede actual pending deadline.'
            error=admin.change('confirm',cid,status=409)
            assert error['error']=='Application profile recovery required; confirmation refused while journal is retained.',error
            assert time.monotonic()<deadline and JOURNAL.exists()
            admin.change('rollback',cid,status=409);assert snapshot()==baseline and live()==old_after_live
            # Console-only exact canonical durable rule-derived remediation;
            # no claim about arbitrary external earlier/live-only chains.
            system('ufw','reload');assert live()==original_live and snapshot()==baseline
            admin.change('rollback',cid);assert not JOURNAL.exists() and not DISABLED.exists()
        evidence('unexpected persisted and direct live-only app drift during ordinary pending: repeat durable-only recovery, sticky old-afterimage confirm refused, exact console canonical preimage required')
        # Independent timer must restore exact live and durable profile image.
        cid=begin(admin,r);kernel(r);packet(4,'tcp')
        try:
            system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
            assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
            wait_for(lambda:not JOURNAL.exists(),125);assert snapshot()==baseline and live()==original_live;packet(4,'tcp',expected=False)
        finally:system('systemctl','start','wallforge-agent.service','wallforge-api.service')
        # Type=simple start does not imply HTTPS listener readiness. The prior
        # exact run passed every A2 assertion then next API GET raced startup.
        wait_for(lambda:system('curl','--cacert',CERT,'-fsS',BASE+'/api/health',check=False).returncode==0,30)
        # Integrated session registry intentionally invalidates old cookie on
        # API restart. Require old-cookie rejection and fresh local PAM login.
        admin.call('/api/auth/me',status=401)
        admin.login('wf-safe-admin','admin',admin_password)
        assert admin.call('/api/auth/me')['role']=='admin'
        assert snapshot()==baseline and live()==original_live and profile.read_bytes()==raw and nss.read_bytes()==edited
        evidence('actual A2 single-profile IPv4/IPv6 TCP/UDP tag/tuple packets, non-tail deny/reject and exact desired/file/live rollback, sticky definition drift and independent host timer')
    finally:
        for server in servers:server.terminate();server.wait(timeout=5)
        if profile.exists():profile.unlink()
        nss.write_bytes(original_nss)
    assert snapshot()==baseline and live()==original_live and not JOURNAL.exists() and not DISABLED.exists()


def expanded_protocol_acceptance(admin,baseline):
    # Only disposable isolated native fixture. No framework/profile/global policy changes.
    caps=admin.call('/api/host/firewall/rules')['ruleCapabilities']
    expected_version=expected_ufw_version()
    assert caps['expandedAvailable'] and caps['observedUfwVersion']==expected_version
    assert caps['qualifiedUfwVersion']==expected_version
    portless=('ipv6','esp','ah','igmp','gre','vrrp')
    supported=portless if expected_version=='0.36.2-6' else portless[:-1]
    assert caps['protocols']==[
        dict(protocol=proto,families=[4,6],selector='destination-single-or-range',available=True)
        for proto in ('tcp','udp')]+[
        dict(protocol='any',families=[4,6],selector='destination-single-tcp-udp',available=True)]+[
        dict(protocol=proto,families=[4] if proto in ('ipv6','igmp') else [4,6],
             selector='portless',available=proto in supported) for proto in portless]
    if expected_version=='0.36.1-4ubuntu0.1':
        before=status_details_native_state()
        for family in (4,6):
            admin.preview(dict(rule(family=family),protocol='vrrp',portStart=None,portEnd=None),status=409)
        assert status_details_native_state()==before and snapshot()==baseline and not JOURNAL.exists() and not DISABLED.exists()
        evidence('Jammy VRRP unavailable on both families and actual previews rejected before any file, live chain, module or pending change')
    for proto in ('any','tcp','udp'):
        admin.preview(dict(rule(),protocol=proto,portStart=None,portEnd=None),status=409)
    for r in (dict(rule(),protocol='any',portEnd=18082),dict(rule(22),protocol='any'),
              dict(rule(),protocol='gre'),dict(rule(),protocol='icmp',portStart=None,portEnd=None),
              dict(rule(family=6),protocol='ipv6',portStart=None,portEnd=None),
              dict(rule(family=6),protocol='igmp',portStart=None,portEnd=None)):
        admin.preview(r,status=409)
    assert snapshot()==baseline and not JOURNAL.exists()
    evidence('native protocol enum, broad portless/management selectors and unsafe any-range rejected before mutation')

    def kernel(r,protocol,expected,action='ACCEPT'):
        args=['iptables' if r['family']==4 else 'ip6tables','-C',
              'ufw-user-input' if r['family']==4 else 'ufw6-user-input','-p',protocol,
              '-s',r['source'],'-d',r['destination']]
        if r['portStart'] is not None:args+=['--dport',str(r['portStart'])]
        args+=['-j',action]
        result=system(*args,check=False)
        assert result.returncode==(0 if expected else 1),(args,result.returncode,result.stderr)
    def row(r):
        inv=admin.call('/api/host/firewall/rules')
        selected=next(x for x in inv['rules'] if x['rule']==r)
        return inv,selected
    # Actual UDP echo listener in the same disposable isolated peer network.
    import subprocess
    import select
    server="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
print('ready',flush=True)
while True:
    data,address=s.recvfrom(1024)
    s.sendto(data,address)
"""
    client="import socket,sys; s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM);s.settimeout(2);s.sendto(b'wf-protocol-probe',(sys.argv[2],int(sys.argv[3])));assert s.recv(64)==b'wf-protocol-probe'"
    peers=[(4,socket.AF_INET,'198.18.0.1'),(6,socket.AF_INET6,'2001:db8:31::1')]
    servers=[]
    try:
        for f,af,ip in peers:
            for port in (18080,18081):
                proc=subprocess.Popen(['python3','-u','-c',server,str(int(af)),ip,str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                servers.append(proc)
                udp_fixture_ready(proc,'P0 UDP fixture readiness')
        def udp(f,port=18080):
            af,ip=next((af,ip) for x,af,ip in peers if x==f)
            return system('ip','netns','exec','wf-peer','python3','-c',client,str(int(af)),ip,str(port),check=False).returncode==0
        for f,af,ip in peers:
            assert not udp(f) and not probe(f)
            r=dict(rule(family=f),protocol='any')
            cid=begin(admin,r)
            assert probe(f,18080,expected=True) and udp(f) and not probe(f,18081) and not udp(f,18081)
            for proto in ('tcp','udp'):kernel(r,proto,True)
            _,selected=row(r);assert selected['manageable'] and not selected['protected'] and selected['destinationPort']=='18080'
            admin.change('confirm',cid)
            for proto in ('tcp','udp'):admin.preview(dict(r,protocol=proto),status=409)
            tail=dict(rule(18090,f),protocol='tcp');tail_cid=begin(admin,tail);admin.change('confirm',tail_cid)
            current=r
            for proto in ('tcp','udp','any'):
                inv,selected=row(current);replacement=dict(r,protocol=proto)
                plan=admin.preview(replacement,'update',selected['position']);admin.change('apply',plan['changeId']);admin.change('confirm',plan['changeId'])
                current=replacement
                assert probe(f,18080)==(proto in ('tcp','any')) and udp(f)==(proto in ('udp','any'))
                for p0 in ('tcp','udp'):kernel(r,p0,proto=='any' or p0==proto)
                inv,selected=row(current);_,tail_row=row(tail);assert selected['position']<tail_row['position']
            _,tail_row=row(tail);p=admin.preview(None,'delete',tail_row['position']);admin.change('apply',p['changeId']);admin.change('confirm',p['changeId'])
            inv,selected=row(r);p=admin.preview(None,'delete',selected['position']);admin.change('apply',p['changeId']);admin.change('confirm',p['changeId'])
            assert not udp(f) and not probe(f)
            for proto in ('tcp','udp'):kernel(r,proto,False)
            assert snapshot()==baseline
        evidence('actual IPv4/IPv6 any single port TCP+UDP, adjacent TCP+UDP blocked, overlap denied, non-tail any/TCP/UDP replacement and exact delete')
    finally:
        for proc in servers:proc.terminate();proc.wait(timeout=10)
    # Every portless native protocol across its supported address families.
    # Inspect actual kernel chains, not fabricated packet effects for tunnel/control protocols.
    for proto in supported:
        for family in ((4,) if proto in ('ipv6','igmp') else (4,6)):
            r=dict(rule(family=family),protocol=proto,portStart=None,portEnd=None)
            cid=begin(admin,r);kernel(r,proto,True)
            _,selected=row(r);assert selected['manageable'] and not selected['protected'] and selected['sourcePort'] is None and selected['destinationPort'] is None
            admin.change('rollback',cid);kernel(r,proto,False);assert snapshot()==baseline
    # Portless action/protocol replacement at non-tail position, then lifecycle.
    r=dict(rule(),protocol='gre',portStart=None,portEnd=None)
    cid=begin(admin,r);admin.change('confirm',cid)
    tail=dict(r,protocol='esp');cid=begin(admin,tail);admin.change('confirm',cid)
    deny=dict(r,action='deny')
    inv,selected=row(r);plan=admin.preview(deny,'update',selected['position']);admin.change('apply',plan['changeId'])
    kernel(deny,'gre',True,'DROP');kernel(r,'gre',False)
    admin.change('rollback',plan['changeId']);kernel(r,'gre',True)
    repl=dict(r,protocol='ah')
    inv,selected=row(r);plan=admin.preview(repl,'update',selected['position']);admin.change('apply',plan['changeId']);admin.change('confirm',plan['changeId'])
    kernel(repl,'ah',True);kernel(r,'gre',False)
    _,selected=row(repl);_,tail_row=row(tail);assert selected['position']<tail_row['position']
    plan=admin.preview(r,'update',selected['position']);admin.change('apply',plan['changeId']);admin.change('confirm',plan['changeId'])
    _,tail_row=row(tail);plan=admin.preview(None,'delete',tail_row['position']);admin.change('apply',plan['changeId']);admin.change('confirm',plan['changeId'])
    inv,selected=row(r);payload=dict(operation='rule-disable',index=selected['position'],rule=None,snapshot=inv['snapshot'],identity=selected['identity'])
    plan=admin.call(PREFIX+'preview',payload);admin.change('apply',plan['changeId']);kernel(r,'gre',False)
    admin.change('confirm',plan['changeId']);inv,selected=row(r);assert not selected['enabled']
    plan=admin.call(PREFIX+'preview',dict(operation='rule-enable',index=None,rule=None,snapshot=inv['snapshot'],identity=selected['identity']))
    admin.change('apply',plan['changeId']);kernel(r,'gre',True);admin.change('rollback',plan['changeId'])
    inv,selected=row(r);assert not selected['enabled'] and not selected['position']
    plan=admin.call(PREFIX+'preview',dict(operation='rule-discard',index=None,rule=None,snapshot=inv['snapshot'],identity=selected['identity']))
    admin.change('apply',plan['changeId']);admin.change('confirm',plan['changeId'])
    assert snapshot()==baseline and not DISABLED.exists()
    evidence('actual selected native portless protocols kernel rules across allowed families; exact rollback and portless desired lifecycle')


def typed_ports_acceptance(admin,baseline):
    # Fixed isolated network; source-bound probes never target actual management ports.
    import select
    caps=admin.call('/api/host/firewall/rules')['ruleCapabilities']['portSelectors']
    assert caps['available'] and caps['maxUnitsPerSelector']==15 and caps['rangeUnits']==2
    def typed(f,proto,src=None,dst=None):
        # Distinct fixed source-port bands per family avoid dual-stack TCP
        # wildcard/TIME_WAIT collisions across serial fixture iterations.
        shift=3000 if f==6 else 0
        source=src if src is not None else [[23000,23009],[23015,23015]]
        return dict(rule(family=f),protocol=proto,portStart=None,portEnd=None,
                    sourcePorts=[[a+shift,b+shift] for a,b in source],
                    destinationPorts=dst if dst is not None else [[18080,18080],[18082,18082]])
    for r in (typed(4,'any'),typed(4,'tcp',dst=[]),typed(4,'tcp',dst=[[22,22],[18080,18080]]),
              typed(6,'udp',dst=[[5442,5444],[18080,18080]]),
              typed(4,'tcp',src=[[100*i+1,100*i+2] for i in range(8)]),
              typed(4,'tcp',src=[[23000,23002],[23002,23003]])):
        admin.preview(r,status=409)
    assert snapshot()==baseline and not JOURNAL.exists()
    # Read-only annotated same-family rule blocks new typed scope even if the
    # apparent port differs. External edits are deliberate disposable fixtures.
    system('ufw','allow','in','proto','tcp','from','198.18.0.2','to','0.0.0.0/0','port','18093','comment','typed-unknown!')
    admin.preview(typed(4,'tcp'),status=409)
    index=next(i for i,line in enumerate(admin.rules(),1) if 'typed-unknown' in line)
    system('ufw','--force','delete',str(index));assert snapshot()==baseline
    peers=[(4,socket.AF_INET,'198.18.0.1','198.18.0.2'),(6,socket.AF_INET6,'2001:db8:31::1','2001:db8:31::2')]
    udp_server="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
print('ready',flush=True)
while True:
    data,address=s.recvfrom(1024)
    s.sendto(data,address)
"""
    udp_client="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
s.settimeout(2)
s.sendto(b'wf-typed-ports',(sys.argv[4],int(sys.argv[5])))
assert s.recv(64)==b'wf-typed-ports'
"""
    servers=[]
    def packet(f,proto,src,dst):
        _,af,host,peer=next(x for x in peers if x[0]==f)
        src+=3000 if f==6 else 0
        if proto=='tcp':
            url=f'http://{host if f==4 else "["+host+"]"}:{dst}/'
            args=['curl','--noproxy','*','--max-time','2','--interface',peer,'--local-port',str(src),'-fsS',url]
        else:args=['python3','-c',udp_client,str(int(af)),peer,str(src),host,str(dst)]
        result=system('ip','netns','exec','wf-peer',*args,check=False)
        # Bind/interface errors are fixture failures, not firewall denial.
        if result.returncode:
            assert not any(token in result.stderr.lower() for token in ('bind failed','failed to bind','could not bind','address already in use')),(f,proto,src,dst,result.returncode,result.stderr)
            assert (proto=='tcp' and result.returncode in (7,28)) or (proto=='udp' and ('TimeoutError' in result.stderr or 'ConnectionRefusedError' in result.stderr)),(f,proto,src,dst,result.returncode,result.stderr)
        print(json.dumps(dict(typedProbeFamily=f,protocol=proto,sourcePort=src,destinationPort=dst,exit=result.returncode,stderr=result.stderr[:240])),flush=True)
        return result.returncode==0
    def locate(r):
        inv=admin.call('/api/host/firewall/rules')
        return inv,next(x for x in inv['rules'] if x['rule']==r)
    def row_change(r,op,commit=True,new=None):
        inv,row=locate(r)
        p=admin.call(PREFIX+'preview',dict(operation=op,index=row['position'],rule=new,snapshot=inv['snapshot'],identity=row['identity']))
        cid=p['changeId'];admin.change('apply',cid)
        if commit:admin.change('confirm',cid)
        return cid
    def kernel(r,expected):
        f=r['family']
        args=['iptables' if f==4 else 'ip6tables','-C','ufw-user-input' if f==4 else 'ufw6-user-input',
              '-p',r['protocol'],'-m','multiport','--dports',','.join(str(a) if a==b else f'{a}:{b}' for a,b in r['destinationPorts']),
              '-m','multiport','--sports',','.join(str(a) if a==b else f'{a}:{b}' for a,b in r['sourcePorts']),
              '-s',r['source'],'-d',r['destination'],'-j','ACCEPT']
        result=system(*args,check=False)
        assert result.returncode==(0 if expected else 1),(args,result.returncode,result.stderr)
    try:
        for f,af,host,peer in peers:
            for port in (18080,18081,18082):
                proc=subprocess.Popen(['python3','-u','-c',udp_server,str(int(af)),host,str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                servers.append(proc)
                udp_fixture_ready(proc,'typed UDP fixture readiness')
        for f,af,host,peer in peers:
            for proto in ('tcp','udp'):
                r=typed(f,proto)
                assert not packet(f,proto,23000,18080)
                cid=begin(admin,r);kernel(r,True)
                assert packet(f,proto,23001,18080) and packet(f,proto,23015,18082)
                assert not packet(f,proto,23014,18080) and not packet(f,proto,23002,18081)
                inv,row=locate(r)
                assert row['manageable'] and not row['protected'] and row['sourcePort']==('26000:26009,26015' if f==6 else '23000:23009,23015') and row['destinationPort']=='18080,18082'
                admin.change('confirm',cid)
                admin.preview(typed(f,proto,src=[[23008,23015]],dst=[[18082,18083]]),status=409)
                admin.preview(dict(rule(family=f),protocol=proto),status=409)
                disjoint=typed(f,proto,src=[[23100,23101]],dst=[[18080,18080]])
                cid=begin(admin,disjoint);admin.change('confirm',cid)
                tail=locate(disjoint)[1]['position']
                replacement=typed(f,proto,src=[[23000,23009]],dst=[[18080,18081]])
                cid=row_change(r,'update',False,replacement);kernel(replacement,True)
                assert packet(f,proto,23003,18081) and not packet(f,proto,23004,18082)
                admin.change('rollback',cid);kernel(r,True)
                assert locate(r)[1]['position']<tail
                row_change(r,'update',True,replacement);kernel(replacement,True)
                row_change(replacement,'rule-disable');kernel(replacement,False)
                saved=DISABLED.read_bytes();state=snapshot()
                assert not packet(f,proto,23005,18080)
                system('systemctl','restart','wallforge-agent.service')
                def agent_inventory_ready():
                    code,data=admin.call('/api/host/firewall/rules',status=(200,503))
                    if code==503:
                        assert data.get('error')=='Safe Apply agent unavailable or response interrupted. Reconnect and check pending change; unconfirmed changes roll back.',data
                        return False
                    return True
                # systemd's active state precedes Python socket readiness;
                # wait only for the actual read endpoint, never retry a write.
                wait_for(agent_inventory_ready,30)
                assert locate(replacement)[1]['enabled'] is False
                cid=row_change(replacement,'rule-enable',False)
                kernel(replacement,True);assert packet(f,proto,23006,18080)
                admin.change('rollback',cid)
                assert snapshot()==state and DISABLED.read_bytes()==saved and not packet(f,proto,23007,18080)
                row_change(replacement,'rule-enable');kernel(replacement,True)
                assert locate(replacement)[1]['position']<locate(disjoint)[1]['position']
                row_change(replacement,'rule-disable')
                row_change(replacement,'rule-discard');assert not DISABLED.exists()
                row_change(disjoint,'delete');assert snapshot()==baseline
                # Real single/single and max-15-units on both sides. A range
                # consumes two units. Use fresh source ports below ephemeral
                # range and already proven listener ports.
                single=typed(f,proto,src=[[23400,23400]],dst=[[18082,18082]])
                cid=begin(admin,single)
                assert packet(f,proto,23400,18082) and not packet(f,proto,23401,18082)
                admin.change('rollback',cid);assert snapshot()==baseline
                max_src=[[24000+3*i,24001+3*i] for i in range(7)]+[[24030,24030]]
                max_dst=[[18080,18081]]+[[18100+3*i,18101+3*i] for i in range(6)]+[[18130,18130]]
                max_rule=typed(f,proto,src=max_src,dst=max_dst)
                cid=begin(admin,max_rule);kernel(max_rule,True)
                assert packet(f,proto,24000,18080) and not packet(f,proto,24002,18080)
                admin.change('rollback',cid);kernel(max_rule,False);assert snapshot()==baseline
        evidence('actual IPv4/IPv6 TCP/UDP typed both-side selector kernel rules, positive and adjacent source/destination negative packets, protected/unknown/overlap refusal, non-tail update, exact dual rollback/restart/order/discard and actual both-side max 15 units')
    finally:
        for proc in servers:proc.terminate();proc.wait(timeout=10)


def host_direction_acceptance(admin,baseline,admin_password):
    # Disposable native guest only. No global forwarding, default route,
    # sysctl or management interface changes; extra veth only for wrong-link
    # and index-drift tests. Peer namespace from network_setup remains isolated.
    import select
    system('ip','link','add','wf-other','type','veth','peer','name','wf-other-peer')
    system('ip','link','set','wf-other','up')
    system('ip','link','set','wf-other-peer','up')
    servers=[]
    peers=[(4,socket.AF_INET,'198.18.0.1','198.18.0.2'),(6,socket.AF_INET6,'2001:db8:31::1','2001:db8:31::2')]
    udp_server="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
print('ready',flush=True)
while True:
    data,address=s.recvfrom(1024)
    s.sendto(data,address)
"""
    udp_client="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
s.settimeout(2)
# Linux OUTPUT DROP may synchronously return EPERM at sendto, with bind
# already successful. Distinguish that exact stage from fixture bind errors.
try:
    s.sendto(b'wf-direction',(sys.argv[4],int(sys.argv[5])))
except PermissionError as e:
    if e.errno!=1:raise
    print('WF_OUTPUT_SENDTO_EPERM',file=sys.stderr)
    sys.exit(77)
assert s.recv(64)==b'wf-direction'
"""
    def packet(f,proto,direction,src,dst):
        _,af,host,peer=next(x for x in peers if x[0]==f)
        src+=4000 if f==6 else 0
        prefix=['ip','netns','exec','wf-peer'] if direction=='in' else []
        local,target=(peer,host) if direction=='in' else (host,peer)
        if proto=='tcp':
            url=f'http://{target if f==4 else "["+target+"]"}:{dst}/'
            args=['curl','--noproxy','*','--max-time','2','--interface',local,'--local-port',str(src),'-fsS',url]
        else:args=['python3','-c',udp_client,str(int(af)),local,str(src),target,str(dst)]
        result=system(*prefix,*args,check=False)
        if result.returncode:
            assert not any(token in result.stderr.lower() for token in ('bind failed','failed to bind','could not bind','address already in use')),(f,proto,src,dst,result.returncode,result.stderr)
            assert ((proto=='tcp' and result.returncode in (7,28)) or
                    (proto=='udp' and ('TimeoutError' in result.stderr or 'ConnectionRefusedError' in result.stderr)) or
                    (proto=='udp' and direction=='out' and result.returncode==77 and result.stderr.strip()=='WF_OUTPUT_SENDTO_EPERM')),(f,proto,direction,src,dst,result.returncode,result.stderr)
        print(json.dumps(dict(directionProbeFamily=f,protocol=proto,direction=direction,sourcePort=src,destinationPort=dst,exit=result.returncode,stderr=result.stderr[:240])),flush=True)
        return result.returncode==0
    def locate(r):
        inv=admin.call('/api/host/firewall/rules')
        return inv,next(x for x in inv['rules'] if x['rule']==r)
    def row_change(r,op,commit=True,new=None):
        inv,row=locate(r)
        p=admin.call(PREFIX+'preview',dict(operation=op,index=row['position'],rule=new,snapshot=inv['snapshot'],identity=row['identity']))
        cid=p['changeId'];admin.change('apply',cid)
        if commit:admin.change('confirm',cid)
        return cid
    def kernel(r,expected):
        f=r['family'];direction=r['direction'];iface=r['interface']
        args=['iptables' if f==4 else 'ip6tables','-C',('ufw' if f==4 else 'ufw6')+'-user-'+('input' if direction=='in' else 'output')]
        if iface:args+=['-i' if direction=='in' else '-o',iface]
        args+=['-p',r['protocol'],'-s',r['source'],'-d',r['destination']]
        if 'sourcePorts' in r:
            def ports(side):return ','.join(str(a) if a==b else f'{a}:{b}' for a,b in r[side+'Ports'])
            args+=['-m','multiport','--dports',ports('destination'),'-m','multiport','--sports',ports('source')]
        elif r['portStart'] is not None:args+=['--dport',str(r['portStart'])]
        args+=['-j',{'allow':'ACCEPT','deny':'DROP','reject':'REJECT'}[r['action']]]
        if r['action']=='reject' and r['protocol']=='tcp':args+=['--reject-with','tcp-reset']
        result=system(*args,check=False);assert result.returncode==(0 if expected else 1),(args,result.returncode,result.stderr)
    def recreate_other():
        old=int(system('cat','/sys/class/net/wf-other/ifindex').stdout)
        system('ip','link','del','wf-other')
        system('ip','link','add','wf-other','type','veth','peer','name','wf-other-peer')
        system('ip','link','set','wf-other','up');system('ip','link','set','wf-other-peer','up')
        new=int(system('cat','/sys/class/net/wf-other/ifindex').stdout);assert old!=new
    try:
        cap=admin.call('/api/host/firewall/rules')['ruleCapabilities']['directionSelectors']
        assert cap['available'] and cap['interfaceAvailable']
        assert cap['directions']==['in','out'] and cap['outboundRequiresBothPorts']
        names={x['name']:x['index'] for x in cap['interfaces']}
        assert {'wf-veth','wf-other'}<=set(names) and 'lo' not in names
        wrong=dict(rule(),direction='in',interface='wf-other')
        out_bad=dict(rule(),direction='out',interface='wf-veth',portStart=None,portEnd=None,
                     sourcePorts=[[25000,25009]],destinationPorts=[[18140,18141]])
        for r in (dict(wrong,interface='lo'),dict(wrong,interface='wf-veth+'),dict(wrong,interface='wf-veth:1'),
                  dict(wrong,interface='not-present'),dict(wrong,direction='route'),
                  dict(wrong,portStart=22,portEnd=22),
                  dict(out_bad,sourcePorts=[]),dict(out_bad,destinationPorts=[]),
                  dict(out_bad,sourcePorts=[[22,22]]),dict(out_bad,destinationPorts=[[5443,5443]]),
                  dict(out_bad,protocol='any')):
            admin.preview(r,status=409)
        # Reused interface name with changed kernel ifindex cannot authorize old preview.
        p=admin.preview(wrong);assert p['interfaceBindings']['wf-other']==names['wf-other'];recreate_other()
        admin.change('apply',p['changeId'],status=409);assert snapshot()==baseline and not JOURNAL.exists()
        cid=begin(admin,wrong);assert admin.pending()['interfaceBindings']['wf-other']!=names['wf-other']
        recreate_other();admin.change('confirm',cid,status=409);assert snapshot()==baseline and not JOURNAL.exists()
        evidence('host scope rejects unqualified interfaces, route, both management port directions and stale reused ifindex at apply/confirm')
        for f,af,host,peer in peers:
            # Positive TCP/UDP listeners on peer for OUTPUT; extra host UDP
            # listener for INPUT interface packet checks.
            for port in (18140,18141):
                proc=subprocess.Popen(['ip','netns','exec','wf-peer','python3','-m','http.server',str(port),'--bind',peer],
                                      stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
                servers.append(proc)
                udp=subprocess.Popen(['ip','netns','exec','wf-peer','python3','-u','-c',udp_server,str(int(af)),peer,str(port)],
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                servers.append(udp);udp_fixture_ready(udp,'peer UDP fixture readiness')
            udp=subprocess.Popen(['python3','-u','-c',udp_server,str(int(af)),host,'18080'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            servers.append(udp);udp_fixture_ready(udp,'host UDP fixture readiness')
        time.sleep(1)
        for f,af,host,peer in peers:
            for proto in ('tcp','udp'):
                assert packet(f,proto,'out',25000,18140) and packet(f,proto,'out',25011,18141)
                assert not packet(f,proto,'in',25100,18080)
                wrong=dict(rule(family=f),protocol=proto,direction='in',interface='wf-other')
                right=dict(wrong,interface='wf-veth')
                cid=begin(admin,wrong);kernel(wrong,True)
                assert not packet(f,proto,'in',25101,18080)
                admin.change('confirm',cid)
                prior_chain=live_forward_listing(f)
                cid=row_change(wrong,'update',False,right);kernel(right,True);kernel(wrong,False)
                assert packet(f,proto,'in',25102,18080)
                admin.change('rollback',cid);kernel(wrong,True);assert live_forward_listing(f)==prior_chain
                assert not packet(f,proto,'in',25103,18080)
                row_change(wrong,'update',True,right)
                inv,row=locate(right);assert row['direction']=='in' and row['interface']=='wf-veth' and row['manageable']
                admin.preview(dict(rule(family=f),protocol=proto),status=409)
                out=dict(family=f,action='deny',protocol=proto,source=right['destination'],destination=right['source'],
                         portStart=None,portEnd=None,sourcePorts=[[25000+(4000 if f==6 else 0),25009+(4000 if f==6 else 0)]],destinationPorts=[[18140,18140]],direction='out',interface='wf-veth')
                cid=begin(admin,out);kernel(out,True)
                assert not packet(f,proto,'out',25001,18140)
                assert packet(f,proto,'out',25010,18140) and packet(f,proto,'out',25002,18141)
                assert packet(f,proto,'in',25104,18080)
                admin.change('confirm',cid)
                out_any=dict(out,interface=None)
                row_change(out,'update',True,out_any);kernel(out_any,True);kernel(out,False)
                assert not packet(f,proto,'out',25003,18140)
                row_change(out_any,'update',True,out)
                row_change(out,'rule-disable');kernel(out,False)
                saved=DISABLED.read_bytes();state=snapshot()
                assert packet(f,proto,'out',25004,18140)
                cid=row_change(out,'rule-enable',False);kernel(out,True)
                assert not packet(f,proto,'out',25005,18140)
                admin.change('rollback',cid);assert snapshot()==state and DISABLED.read_bytes()==saved
                if f==4 and proto=='tcp':
                    old_instance=admin.call('/api/auth/me')['instance']
                    cid=row_change(out,'rule-enable',False);kernel(out,True)
                    assert not packet(f,proto,'out',25007,18140)
                    try:
                        system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
                        assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
                        wait_for(lambda:not JOURNAL.exists(),125)
                        assert snapshot()==state and DISABLED.read_bytes()==saved
                        kernel(out,False)
                        assert packet(f,proto,'out',25008,18140)
                    finally:
                        system('systemctl','start','wallforge-agent.service','wallforge-api.service')
                    wait_for(lambda:system('curl','--cacert',CERT,'-fsS',BASE+'/api/health',check=False).returncode==0,30)
                    # An API process restart deliberately invalidates the in-memory lease.
                    # Prove old-cookie rejection, then a new genuine PAM sign-in. No write replay.
                    admin.call('/api/auth/me',status=401)
                    admin.login('wf-safe-admin','admin',admin_password)
                    assert admin.call('/api/auth/me')['instance']!=old_instance
                    evidence('scoped OUTPUT recovery invalidates pre-restart session; fresh PAM lease required')
                    def direction_ready():
                        code,data=admin.call('/api/host/firewall/rules',status=(200,503))
                        if code==503:
                            assert data.get('error')=='Safe Apply agent unavailable or response interrupted. Reconnect and check pending change; unconfirmed changes roll back.',data
                            return False
                        return True
                    wait_for(direction_ready,30)
                    evidence('independent host timer restored exact scoped OUTPUT dual preimage and actual outbound reachability with API/agent stopped')
                row_change(out,'rule-enable');kernel(out,True)
                row_change(out,'rule-disable');row_change(out,'rule-discard')
                assert not DISABLED.exists() and packet(f,proto,'out',25006,18140)
                row_change(right,'delete');assert snapshot()==baseline
            # Direction-changing replacement at a non-tail family position:
            # actual INPUT removed, OUTPUT inserted at same logical row,
            # then exact rollback and confirmed reverse replacement.
            old=dict(rule(family=f),direction='in',interface='wf-veth')
            tail=dict(rule(18090,f),direction='in',interface='wf-veth')
            cid=begin(admin,old);admin.change('confirm',cid)
            cid=begin(admin,tail);admin.change('confirm',cid)
            out=dict(family=f,action='deny',protocol='tcp',source=old['destination'],destination=old['source'],
                     portStart=None,portEnd=None,sourcePorts=[[25200+(4000 if f==6 else 0),25209+(4000 if f==6 else 0)]],destinationPorts=[[18140,18140]],direction='out',interface='wf-veth')
            cid=row_change(old,'update',False,out);kernel(out,True);kernel(old,False)
            assert locate(out)[1]['position']<locate(tail)[1]['position']
            assert not packet(f,'tcp','out',25200,18140) and not packet(f,'tcp','in',25201,18080)
            admin.change('rollback',cid);kernel(old,True);kernel(out,False)
            assert packet(f,'tcp','in',25202,18080)
            row_change(old,'update',True,out);row_change(out,'update',True,old)
            assert locate(old)[1]['position']<locate(tail)[1]['position']
            row_change(tail,'delete');row_change(old,'delete');assert snapshot()==baseline
            # Scope on P0 portless is incoming only; kernel check, not tunnel traffic claim.
            gre=dict(rule(family=f),protocol='gre',portStart=None,portEnd=None,direction='in',interface='wf-veth')
            cid=begin(admin,gre);kernel(gre,True);admin.change('rollback',cid);kernel(gre,False);assert snapshot()==baseline
        evidence('actual IPv4/IPv6 TCP/UDP INPUT interface negative/wrong-link/positive and OUTPUT deny scoped/any-interface, adjacent source/destination positive, direction independence, exact cross-direction non-tail replacement, dual lifecycle/order/rollback and inbound GRE kernel')
    finally:
        for proc in servers:proc.terminate();proc.wait(timeout=10)
        system('ip','link','del','wf-other',check=False)



# Independent exact active Ubuntu UFW 0.36.2-6 sysctl policy fixture.
# These helpers are called only in the positively attested disposable native VM.
ROUTE_STOCK_LIVE={
    'net.ipv4.conf.all.accept_redirects':'0','net.ipv4.conf.default.accept_redirects':'0',
    'net.ipv6.conf.all.accept_redirects':'0','net.ipv6.conf.default.accept_redirects':'0',
    'net.ipv4.icmp_echo_ignore_broadcasts':'1','net.ipv4.icmp_ignore_bogus_error_responses':'1',
    'net.ipv4.icmp_echo_ignore_all':'0','net.ipv4.conf.all.log_martians':'0',
    'net.ipv4.conf.default.log_martians':'0',
}


def observe_route_stock_live():
    return {key:system('sysctl','-n',key).stdout.strip() for key in ROUTE_STOCK_LIVE}


def fixture_set_route_live(values):
    # ip_forward host/router transition can reset other network defaults.
    # The disposable CI fixture owns these temporary changes, never product.
    for key,value in values.items():
        if system('sysctl','-n',key).stdout.strip()!=value:system('sysctl','-w',f'{key}={value}')
    assert observe_route_stock_live()==values


def live_forward_listing(family):
    binary='iptables' if family==4 else 'ip6tables'
    chain=('ufw' if family==4 else 'ufw6')+'-user-forward'
    return system(binary,'-S',chain).stdout


def routed_forwarding_acceptance(admin,baseline,admin_password):
    # This fixture runs ONLY inside the disposable native VM. The product
    # never writes forwarding sysctls or route tables. Save/restore explicit
    # forwarding values and verify host default routes stay unchanged.
    import select
    ing,eg='wf-route-in','wf-route-out'
    srcns,dstns='wf-route-src','wf-route-dst'
    sx,dx='wf-route-s','wf-route-d'
    peers=[(4,socket.AF_INET,'198.18.40.2','198.18.41.2','198.18.40.1','198.18.41.1',24),
           (6,socket.AF_INET6,'2001:db8:40::2','2001:db8:41::2','2001:db8:40::1','2001:db8:41::1',64)]
    default_routes=[system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]
    def syskey(f,name=None):
        return ('net.ipv4.ip_forward' if f==4 else 'net.ipv6.conf.all.forwarding') if name is None else f'net.ipv{f}.conf.{name}.forwarding'
    def readkey(key):return system('sysctl','-n',key).stdout.strip()
    def writekey(key,value):system('sysctl','-w',f'{key}={value}')
    # Preserve preexisting per-interface forwarding values as well, because
    # Linux global forwarding switch can update interface defaults.
    preserved={}
    preserved_stock=observe_route_stock_live()
    assert preserved_stock==ROUTE_STOCK_LIVE,dict(stockLive=preserved_stock)
    for f in (4,6):
        preserved[syskey(f)]=readkey(syskey(f))
        for path in pathlib.Path(f'/proc/sys/net/ipv{f}/conf').iterdir():
            key=syskey(f,path.name)
            if key not in preserved:
                preserved[key]=readkey(key)
    servers=[]
    udp_server="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
print('ready',flush=True)
while True:
    data,address=s.recvfrom(1024)
    s.sendto(data,address)
"""
    udp_client="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
s.settimeout(2)
s.sendto(b'wf-route',(sys.argv[4],int(sys.argv[5])))
assert s.recv(64)==b'wf-route'
"""
    def routed(f,proto,ingress=ing,egress=eg):
        _,_,source,destination,*_=next(x for x in peers if x[0]==f)
        shift=1000 if f==6 else 0
        prefix=32 if f==4 else 128
        return dict(family=f,action='allow',protocol=proto,source=f'{source}/{prefix}',destination=f'{destination}/{prefix}',
                    portStart=None,portEnd=None,sourcePorts=[[30000+shift,30029+shift],[30035+shift,30035+shift]],
                    destinationPorts=[[18200,18200],[18202,18202]],direction='route',interface=None,inputInterface=ingress,outputInterface=egress)
    def packet(f,proto,src,dst):
        _,af,source,destination,*_=next(x for x in peers if x[0]==f)
        src+=1000 if f==6 else 0
        if proto=='tcp':
            url=f'http://{destination if f==4 else "["+destination+"]"}:{dst}/'
            args=['curl','--noproxy','*','--max-time','2','--interface',source,'--local-port',str(src),'-fsS',url]
        else:args=['python3','-c',udp_client,str(int(af)),source,str(src),destination,str(dst)]
        result=system('ip','netns','exec',srcns,*args,check=False)
        if result.returncode:
            assert not any(token in result.stderr.lower() for token in ('bind failed','failed to bind','could not bind','address already in use')),(f,proto,src,dst,result.returncode,result.stderr)
            assert (proto=='tcp' and result.returncode in (7,28)) or (proto=='udp' and ('TimeoutError' in result.stderr or 'ConnectionRefusedError' in result.stderr)),(f,proto,src,dst,result.returncode,result.stderr)
        print(json.dumps(dict(routeProbeFamily=f,protocol=proto,sourcePort=src,destinationPort=dst,exit=result.returncode,stderr=result.stderr[:240])),flush=True)
        return result.returncode==0
    def locate(r):
        inv=admin.call('/api/host/firewall/rules')
        return inv,next(x for x in inv['rules'] if x['rule']==r)
    def row_change(r,op,commit=True,new=None):
        inv,row=locate(r)
        p=admin.call(PREFIX+'preview',dict(operation=op,index=row['position'],rule=new,snapshot=inv['snapshot'],identity=row['identity']))
        if r.get('direction')=='route' or (new is not None and new.get('direction')=='route'):
            assert p['routeBindings'] and {ing,eg}<=set(p['interfaceBindings'])
        cid=p['changeId'];admin.change('apply',cid)
        if commit:admin.change('confirm',cid)
        return cid
    def kernel(r,expected):
        f=r['family']
        def ports(side):return ','.join(str(a) if a==b else f'{a}:{b}' for a,b in r[side+'Ports'])
        args=['iptables' if f==4 else 'ip6tables','-C',('ufw' if f==4 else 'ufw6')+'-user-forward',
              '-i',r['inputInterface'],'-o',r['outputInterface'],'-p',r['protocol'],'-m','multiport','--dports',ports('destination'),
              '-m','multiport','--sports',ports('source'),'-s',r['source'],'-d',r['destination'],'-j',{'allow':'ACCEPT','deny':'DROP','reject':'REJECT'}[r['action']]]
        if r['action']=='reject' and r['protocol']=='tcp':args+=['--reject-with','tcp-reset']
        result=system(*args,check=False);assert result.returncode==(0 if expected else 1),(args,result.returncode,result.stderr)
    try:
        for ns in (srcns,dstns):system('ip','netns','add',ns)
        for link,peer,ns in ((ing,sx,srcns),(eg,dx,dstns)):
            system('ip','link','add',link,'type','veth','peer','name',peer)
            system('ip','link','set',peer,'netns',ns)
            system('ip','link','set',link,'up')
            system('ip','-n',ns,'link','set',peer,'up');system('ip','-n',ns,'link','set','lo','up')
        for f,af,source,destination,srcgw,dstgw,prefix in peers:
            flag=['-6'] if f==6 else []
            nodad=['nodad'] if f==6 else []
            for link,addr in ((ing,srcgw),(eg,dstgw)):
                system('ip',*flag,'addr','add',f'{addr}/{prefix}','dev',link,*nodad)
            for ns,peer,addr in ((srcns,sx,source),(dstns,dx,destination)):
                system('ip','-n',ns,*flag,'addr','add',f'{addr}/{prefix}','dev',peer,*nodad)
            # Static peer routes only; never change the host default route.
            srcnet='198.18.40.0/24' if f==4 else '2001:db8:40::/64'
            dstnet='198.18.41.0/24' if f==4 else '2001:db8:41::/64'
            system('ip','-n',srcns,*flag,'route','add',dstnet,'via',srcgw)
            system('ip','-n',dstns,*flag,'route','add',srcnet,'via',dstgw)
            # A paused per-link forwarding flag must block preview; both
            # global/per-link values are explicitly fixture-controlled.
            writekey(syskey(f,ing),0)
            admin.preview(routed(f,'tcp'),status=409)
            assert readkey(syskey(f,ing))=='0' and snapshot()==baseline and not JOURNAL.exists()
            writekey(syskey(f),1)
            writekey(syskey(f,ing),1);writekey(syskey(f,eg),1)
            fixture_set_route_live(ROUTE_STOCK_LIVE)
            for port in (18200,18201,18202):
                proc=subprocess.Popen(['ip','netns','exec',dstns,'python3','-m','http.server',str(port),'--bind',destination],
                                      stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True);servers.append(proc)
                udp=subprocess.Popen(['ip','netns','exec',dstns,'python3','-u','-c',udp_server,str(int(af)),destination,str(port)],
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);servers.append(udp)
                udp_fixture_ready(udp,'routed UDP fixture readiness')
        assert [system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]==default_routes
        time.sleep(1)
        caps=admin.call('/api/host/firewall/rules')['ruleCapabilities']
        # The distro postinst creates stock hooks even though neither is
        # executable. Verify the untouched real installed policy, not a fixture
        # that deletes or bypasses its reload safety preconditions.
        hooks={}
        for name in ('before.init','after.init'):
            path=pathlib.Path('/etc/ufw')/name
            template=pathlib.Path('/usr/share/ufw')/name
            info=path.stat()
            assert not path.is_symlink() and info.st_uid==0 and not info.st_mode&0o133 and path.read_bytes()==template.read_bytes()
            hooks[name]=dict(mode=oct(info.st_mode&0o777),stock=True)
        print(json.dumps(dict(routeDiscovery=caps['routeSelectors'],stockHooks=hooks,stockLive=observe_route_stock_live(),
                              filterPolicies={str(f):[l for l in system('iptables' if f==4 else 'ip6tables','-S').stdout.splitlines() if l.startswith('-P ')] for f in (4,6)})),flush=True)
        assert caps['routeSelectors']['available'] and caps['directionSelectors']['routeAvailable'],caps['routeSelectors']
        assert all(x['forwarding']=='enabled' and x['available'] for x in caps['routeSelectors']['families'])
        assert caps['routeSelectors']['reloadPolicyQualified'] and caps['routeSelectors']['liveReloadQualified'] and caps['routeSelectors']['configuredDefaultPolicy']=='drop'
        # A2/P2B mixed actual native incompatibility in the existing safe,
        # forwarding-enabled disposable route fixture (no product sysctl write).
        pfile=pathlib.Path('/etc/ufw/applications.d/wf-a2-route-incompatibility')
        nss=pathlib.Path('/etc/nsswitch.conf');nss_original=nss.read_bytes()
        assert not pfile.exists() and not pfile.is_symlink()
        mixed_profile_bytes=b'[WF A2 Route Incompatibility]\ntitle=Test\ndescription=VM only\nports=18095/tcp\n'
        mixed_original_live=[system('iptables','-S').stdout,system('ip6tables','-S').stdout]
        mixed_forwarding={str(p):p.read_text() for f in (4,6) for p in pathlib.Path(f'/proc/sys/net/ipv{f}/conf').glob('*/forwarding')}
        try:
            pfile.write_bytes(mixed_profile_bytes);pfile.chmod(0o644)
            edited,count=re.subn(rb'(?m)^[ \t]*services[ \t]*:[^\r\n]*',b'services: files',nss_original);assert count==1;nss.write_bytes(edited)
            catalog=admin.call('/api/host/firewall/application-profiles')
            row=next(x for x in catalog['items'] if x['name']=='WF A2 Route Incompatibility')
            assert catalog['available'] and row['available']
            profile_rule=dict(rule(18095,4),applicationProfile=row['name'],profileDefinitionSha256=row['definitionSha256'],profileSourceSha256=row['sourceSha256'])
            cap=admin.call('/api/host/firewall/rules')['ruleCapabilities']
            assert cap['applicationProfileSelectors']['available'] and cap['routeSelectors']['available']
            route=routed(4,'tcp')
            cid=begin(admin,route);admin.change('confirm',cid);kernel(route,True)
            routed_files=snapshot();routed_live=[system('iptables','-S').stdout,system('ip6tables','-S').stdout]
            cap=admin.call('/api/host/firewall/rules')['ruleCapabilities']
            assert cap['routeSelectors']['available'] and not cap['applicationProfileSelectors']['available']
            admin.preview(profile_rule,status=409)
            assert snapshot()==routed_files and [system('iptables','-S').stdout,system('ip6tables','-S').stdout]==routed_live and not JOURNAL.exists()
            row_change(route,'delete')
            assert snapshot()==baseline and [system('iptables','-S').stdout,system('ip6tables','-S').stdout]==mixed_original_live
            cid=begin(admin,profile_rule);admin.change('confirm',cid)
            tag="'dapp_WF%20A2%20Route%20Incompatibility'"
            checked=system('iptables','-C','ufw-user-input','-p','tcp','-s',profile_rule['source'],'-d',profile_rule['destination'],'--dport','18095','-m','comment','--comment',tag,'-j','ACCEPT',check=False)
            assert checked.returncode==0,checked.stderr
            profile_files=snapshot();profile_live=[system('iptables','-S').stdout,system('ip6tables','-S').stdout]
            cap=admin.call('/api/host/firewall/rules')['ruleCapabilities']
            assert cap['applicationProfileSelectors']['available'] and not cap['routeSelectors']['available'] and not cap['directionSelectors']['routeAvailable']
            admin.preview(route,status=409)
            assert snapshot()==profile_files and [system('iptables','-S').stdout,system('ip6tables','-S').stdout]==profile_live and not JOURNAL.exists()
            row_change(profile_rule,'delete')
            assert snapshot()==baseline and [system('iptables','-S').stdout,system('ip6tables','-S').stdout]==mixed_original_live and not JOURNAL.exists()
            assert pfile.read_bytes()==mixed_profile_bytes and nss.read_bytes()==edited
        finally:
            pfile.unlink(missing_ok=True);nss.write_bytes(nss_original)
        assert not pfile.exists() and nss.read_bytes()==nss_original and snapshot()==baseline and not JOURNAL.exists()
        assert [system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]==default_routes
        assert {str(p):p.read_text() for f in (4,6) for p in pathlib.Path(f'/proc/sys/net/ipv{f}/conf').glob('*/forwarding')}==mixed_forwarding
        evidence('actual native A2/P2B independently eligible profile and routed modes cannot coexist; both direction previews rejected with exact files/live/forwarding/routes unchanged')
        # The installed UI must operate while this exact independently-qualified
        # disposable dual-stack peer fixture is still live. The CI runner
        # publishes its private temporary relay only during the test pause,
        # removes it and proves the original file preimage before signaling.
        if os.environ.get('WALLFORGE_P2B_BROWSER_GATE')=='1':
            browser_gate=pathlib.Path('/var/tmp/wf-p2b-browser-gate')
            browser_gate.mkdir(mode=0o700)
            ready_file=browser_gate/'ready'
            done_file=browser_gate/'done'
            try:
                assert snapshot()==baseline and not JOURNAL.exists() and not DISABLED.exists()
                ready_tmp=browser_gate/'ready.tmp'
                ready_tmp.write_text('READY\n')
                ready_tmp.replace(ready_file)
                wait_for(done_file.is_file,600) # fixture coordination only; product deadlines unchanged
                info=done_file.lstat()
                import stat
                assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_size<=16
                assert done_file.read_text()=='PASS\n','Installed native P2B browser gate did not pass'
                assert snapshot()==baseline and not JOURNAL.exists() and not DISABLED.exists()
                assert [system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]==default_routes
                assert observe_route_stock_live()==ROUTE_STOCK_LIVE
                for f in (4,6):
                    assert all(readkey(syskey(f,link))=='1' for link in (None,ing,eg))
                evidence('mandatory installed P2B browser gate completed within exact live routed peer fixture and restored baseline before backend packet acceptance')
            finally:
                ready_file.unlink(missing_ok=True)
                (browser_gate/'ready.tmp').unlink(missing_ok=True)
                done_file.unlink(missing_ok=True)
                (browser_gate/'done.tmp').unlink(missing_ok=True)
                browser_gate.rmdir()
        assert snapshot()==baseline and not JOURNAL.exists() and not DISABLED.exists()
        admin.login('wf-safe-admin','admin',admin_password)
        # Actual global forwarding and interface names are insufficient: one
        # forwarding-enabled non-loopback interface cannot form a safe pair.
        names=[i['name'] for i in caps['directionSelectors']['interfaces'] if i['name'] not in ('all','default')]
        links={name:readkey(syskey(4,name)) for name in names}
        try:
            for name in names:writekey(syskey(4,name),1 if name==eg else 0)
            available=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
            v4=next(f for f in available['families'] if f['family']==4)
            assert v4['forwarding']=='enabled' and not v4['available'] and [i['name'] for i in v4['eligibleInterfaces']]==[eg],v4
            admin.preview(routed(4,'tcp'),status=409)
            assert snapshot()==baseline and not JOURNAL.exists()
        finally:
            for name,value in links.items():writekey(syskey(4,name),value)
        fixture_set_route_live(ROUTE_STOCK_LIVE)
        # Disk policy is still stock but live values/policies drifted. Preview
        # must not mutate or silently reapply the disk configuration.
        live_key='net.ipv4.icmp_echo_ignore_all'
        try:
            writekey(live_key,1)
            observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
            assert observed['reloadPolicyQualified'] and not observed['liveReloadQualified'] and not observed['available']
            admin.preview(routed(4,'tcp'),status=409)
            assert readkey(live_key)=='1' and snapshot()==baseline and not JOURNAL.exists()
        finally:writekey(live_key,0)
        try:
            system('iptables','-P','FORWARD','ACCEPT')
            observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
            assert observed['reloadPolicyQualified'] and not observed['liveReloadQualified'] and not observed['available']
            admin.preview(routed(4,'tcp'),status=409)
            assert system('iptables','-S','FORWARD').stdout.splitlines()[0]=='-P FORWARD ACCEPT' and snapshot()==baseline and not JOURNAL.exists()
        finally:system('iptables','-P','FORWARD','DROP')
        assert admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']['liveReloadQualified']
        evidence('live stock settings and effective built-in policies required; one-link forwarding and preexisting live sysctl/policy drift refused without writes')
        # Root fixture temporarily changes config bytes, not live settings.
        # Preview must fail before any UFW reload or forwarding write.
        sysctl_path=pathlib.Path('/etc/ufw/sysctl.conf')
        for path,extra in ((sysctl_path,b'\nnet/ipv4/ip_forward=1\n'),
                           (sysctl_path,b'\nnet/ipv6/conf/all/disable_ipv6=1\n'),
                           (sysctl_path,b'\nnet/ipv4/conf/all/rp_filter=1\n'),
                           (sysctl_path,b'\nnet/ipv4/conf/all/log_martians=1\n'),
                           (pathlib.Path('/etc/ufw/before.rules'),b'\n# route fixture custom framework marker\n')):
            original=path.read_bytes()
            try:
                path.write_bytes(original+extra)
                observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
                assert not observed['available'] and not observed['reloadPolicyQualified']
                admin.preview(routed(4,'tcp'),status=409)
                assert snapshot()==baseline and not JOURNAL.exists() and readkey(syskey(4))=='1'
            finally:path.write_bytes(original)
        for name,old_token,new_token in (('/etc/default/ufw',b'IPV6=yes',b'IPV6=no'),
                                        ('/etc/ufw/ufw.conf',b'ENABLED=yes',b'ENABLED=no'),
                                        ('/etc/ufw/ufw.conf',b'LOGLEVEL=low',b'LOGLEVEL=high')):
            path=pathlib.Path(name);original=path.read_bytes()
            assert old_token in original
            try:
                path.write_bytes(original.replace(old_token,new_token,1))
                code,data=admin.call('/api/host/firewall/rules',status=(200,409))
                if code==200:
                    observed=data['ruleCapabilities']['routeSelectors']
                    assert not observed['available'] and not observed['reloadPolicyQualified']
                else:assert data.get('error')
                admin.preview(routed(4,'tcp'),status=409)
                assert snapshot()==baseline and not JOURNAL.exists()
            finally:path.write_bytes(original)
        # Harmless whole-line comments/blank lines do not disqualify stock
        # active semantics. Their raw bytes remain bound to the policy digest.
        original=sysctl_path.read_bytes()
        try:
            sysctl_path.write_bytes(original+b'\n# fixture comment only\n\n')
            observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
            assert observed['available'] and observed['reloadPolicyQualified']
            assert observed['reloadPolicyDigest']!=caps['routeSelectors']['reloadPolicyDigest']
        finally:sysctl_path.write_bytes(original)
        assert admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']['reloadPolicyDigest']==caps['routeSelectors']['reloadPolicyDigest']
        evidence('exact stock active UFW sysctl policy qualified; forwarding, disable_ipv6, rp_filter and overrides refused with no writes to live forwarding')
        # Exact inactive stock copies are qualified; executable or modified
        # copies block mutation. The fixture never reloads with a changed hook.
        for name in hooks:
            path=pathlib.Path('/etc/ufw')/name
            original=path.read_bytes();mode=path.stat().st_mode&0o777
            try:
                path.chmod(mode|0o100)
                observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
                assert not observed['available'] and not observed['reloadPolicyQualified']
                admin.preview(routed(4,'tcp'),status=409)
                assert snapshot()==baseline and not JOURNAL.exists()
                path.chmod(mode);path.write_bytes(original+b'\n# custom inactive fixture hook\n')
                observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
                assert not observed['available'] and not observed['reloadPolicyQualified']
                admin.preview(routed(4,'tcp'),status=409)
                assert snapshot()==baseline and not JOURNAL.exists()
            finally:path.chmod(mode);path.write_bytes(original)
            assert admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']['reloadPolicyDigest']==caps['routeSelectors']['reloadPolicyDigest']
        evidence('untouched Ubuntu stock inactive init hooks qualified; executable/custom copies refused before mutation and exact restoration requalifies')
        # Unknown same-family user scope is opaque and blocks expanded route.
        system('ufw','allow','in','proto','tcp','from','198.18.0.2','to','0.0.0.0/0','port','18093','comment','route-unknown!')
        admin.preview(routed(4,'tcp'),status=409)
        index=next(i for i,line in enumerate(admin.rules(),1) if 'route-unknown' in line)
        system('ufw','--force','delete',str(index));assert snapshot()==baseline
        for bad in (dict(routed(4,'tcp'),sourcePorts=[]),dict(routed(4,'tcp'),destinationPorts=[[22,22]]),
                    dict(routed(4,'tcp'),sourcePorts=[[5443,5443]]),dict(routed(4,'tcp'),protocol='any'),
                    dict(routed(4,'tcp'),source='0.0.0.0/0'),dict(routed(4,'tcp'),destination='198.18.40.0/24'),
                    dict(routed(4,'tcp'),outputInterface=ing),dict(routed(4,'tcp'),outputInterface='wf-absent')):
            admin.preview(bad,status=409)
        # Forwarding drift before apply and during confirmation. No agent
        # writes sysctl: it rejects or restores exact rule/state preimage.
        r=routed(4,'tcp');p=admin.preview(r)
        writekey(syskey(4,ing),0);admin.change('apply',p['changeId'],status=409)
        assert snapshot()==baseline and not JOURNAL.exists() and readkey(syskey(4,ing))=='0'
        writekey(syskey(4,ing),1);cid=begin(admin,r)
        writekey(syskey(4,ing),0);admin.change('confirm',cid,status=409)
        assert snapshot()==baseline and not JOURNAL.exists() and readkey(syskey(4,ing))=='0'
        writekey(syskey(4,ing),1)
        # Simulate unsupported external root edit while a route is pending.
        # Durable files restored but no live reload with unqualified policy;
        # verify actual kernel still has rule and retained journal, then restore
        # exact external config and explicitly retry safe recovery.
        cid=begin(admin,r);kernel(r,True)
        policy_path=pathlib.Path('/etc/ufw/sysctl.conf');policy_bytes=policy_path.read_bytes()
        try:
            policy_path.write_bytes(policy_bytes+b'\n# external pending reload policy edit\n')
            error=admin.change('rollback',cid,status=409)
            assert 'live rollback unverified' in error['error']
            assert snapshot()==baseline and JOURNAL.exists()
            kernel(r,True)
        finally:policy_path.write_bytes(policy_bytes)
        admin.change('rollback',cid);kernel(r,False);assert snapshot()==baseline and not JOURNAL.exists()
        evidence('routed preview/apply/confirm require existing global+both link forwarding, qualified stock reload/framework and known scope; external policy drift preserves journal and does not claim live rollback; exact recovery after policy restore')
        # Live sysctl and built-in drift during pending do not get reapplied by
        # UFW rollback. Restore durable files, retain journal and prove the
        # actual live pending body still exists until operator restores policy.
        for change_live,restore_live,observe,expected in (
                (lambda:writekey(live_key,1),lambda:writekey(live_key,0),lambda:readkey(live_key),'1'),
                (lambda:system('iptables','-P','FORWARD','ACCEPT'),lambda:system('iptables','-P','FORWARD','DROP'),
                 lambda:system('iptables','-S','FORWARD').stdout.splitlines()[0],'-P FORWARD ACCEPT')):
            original_chain=live_forward_listing(4);cid=begin(admin,r);kernel(r,True)
            pending_chain=live_forward_listing(4)
            try:
                change_live()
                error=admin.change('rollback',cid,status=409)
                assert 'live rollback unverified' in error['error'] and snapshot()==baseline and JOURNAL.exists()
                assert observe()==expected and live_forward_listing(4)==pending_chain
            finally:restore_live()
            admin.change('rollback',cid);assert live_forward_listing(4)==original_chain and not JOURNAL.exists();kernel(r,False)
        # A completed pending Apply also binds the exact live postimage.
        # External live route edits are not silently erased by a full reload.
        original_chain=live_forward_listing(4);cid=begin(admin,r);pending_chain=live_forward_listing(4)
        cmd=['iptables','-A','ufw-user-forward','-i',ing,'-o',eg,'-p','tcp','--dport','18201','-j','DROP']
        system(*cmd)
        try:
            changed=live_forward_listing(4)
            assert changed!=pending_chain
            error=admin.change('rollback',cid,status=409)
            assert 'live rollback unverified' in error['error'] and snapshot()==baseline and JOURNAL.exists()
            assert live_forward_listing(4)==changed
        finally:system('iptables','-D',*cmd[2:])
        admin.change('rollback',cid);assert live_forward_listing(4)==original_chain and not JOURNAL.exists()
        # Host-only changes with an existing routed snapshot must also bind
        # the reload configuration and exact live route preimage. Capture a
        # genuinely active route, then introduce external live/opaque drift.
        cid=begin(admin,r);admin.change('confirm',cid)
        initial=snapshot();initial_chain=live_forward_listing(4);kernel(r,True)
        cmd=['iptables','-A','ufw-user-forward','-i',ing,'-o',eg,'-p','tcp','--dport','18201','-j','DROP']
        system(*cmd)
        try:
            observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
            assert not observed['liveReloadQualified'] and not observed['available']
            admin.preview(rule(18090,4),status=409);assert snapshot()==initial and not JOURNAL.exists()
        finally:system('iptables','-D',*cmd[2:])
        assert live_forward_listing(4)==initial_chain
        config=pathlib.Path('/etc/ufw/ufw.conf');hook=pathlib.Path('/etc/ufw/before.init')
        for path,extra in ((config,b'\n# pending config digest drift\n'),(hook,b'\n# pending custom hook\n')):
            cid=begin(admin,rule(18090,4));original=path.read_bytes()
            pending=admin.pending();assert not pending['routeBindings']
            try:
                path.write_bytes(original+extra)
                error=admin.change('rollback',cid,status=409)
                assert 'live rollback unverified' in error['error'] and snapshot()==initial and JOURNAL.exists()
                assert live_forward_listing(4)==initial_chain
                assert system('iptables','-C','ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18090','-j','ACCEPT',check=False).returncode==0
            finally:path.write_bytes(original)
            admin.change('rollback',cid)
            assert snapshot()==initial and live_forward_listing(4)==initial_chain and not JOURNAL.exists()
            assert system('iptables','-C','ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18090','-j','ACCEPT',check=False).returncode==1
        row_change(r,'delete');assert snapshot()==baseline
        # Direct live-only owned user-forward rules with NO persisted route
        # refs must block legacy host and global toggle mutations as well.
        system(*cmd)
        try:
            admin.preview(rule(18090,4),status=409)
            admin.preview(None,'disable',status=409)
            assert snapshot()==baseline and not JOURNAL.exists()
        finally:system('iptables','-D',*cmd[2:])
        for plan in (admin.preview(rule(18090,4)),admin.preview(None,'disable')):
            system(*cmd)
            try:
                admin.change('apply',plan['changeId'],status=409)
                assert snapshot()==baseline and not JOURNAL.exists()
            finally:system('iptables','-D',*cmd[2:])
        cid=begin(admin,rule(18090,4));system(*cmd)
        pending_chain=live_forward_listing(4)
        try:
            error=admin.change('rollback',cid,status=409)
            assert 'live rollback unverified' in error['error'] and snapshot()==baseline and JOURNAL.exists()
            assert live_forward_listing(4)==pending_chain
            assert system('iptables','-C','ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18090','-j','ACCEPT',check=False).returncode==0
        finally:system('iptables','-D',*cmd[2:])
        admin.change('rollback',cid);assert snapshot()==baseline and not JOURNAL.exists()
        assert system('iptables','-C','ufw-user-input','-p','tcp','-s','198.18.0.2/32','-d','198.18.0.1/32','--dport','18090','-j','ACCEPT',check=False).returncode==1
        evidence('live-only owned FORWARD drift without persisted routes refused for legacy host/toggle preview and apply; pending recovery retains live entries/journal until local drift removed')
        system('ufw','route','deny','in','on',ing,'out','on',eg,'proto','tcp','from','198.18.40.2','port','30040','to','198.18.41.2','port','18200','comment','fixture-route-opaque')
        try:
            observed=admin.call('/api/host/firewall/rules')['ruleCapabilities']['routeSelectors']
            assert not observed['available'] and not observed['liveReloadQualified']
            admin.preview(rule(18090,4),status=409);assert not JOURNAL.exists()
        finally:
            index=next(i for i,line in enumerate(admin.rules(),1) if 'fixture-route-opaque' in line)
            system('ufw','--force','delete',str(index))
        assert snapshot()==baseline and not JOURNAL.exists()
        evidence('pending live policy drift retains journal and exact actual chain; host-only pending with existing route guards ufw.conf/hooks, live chain drift and opaque routed records; exact reload restores original ordered kernel chain')
        for f,af,source,destination,*_ in peers:
            for proto in ('tcp','udp'):
                assert not packet(f,proto,30000,18200)
                wrong=routed(f,proto,eg,ing);right=routed(f,proto)
                original_chain=live_forward_listing(f)
                cid=begin(admin,wrong);kernel(wrong,True)
                assert not packet(f,proto,30001,18200)
                admin.change('confirm',cid)
                tail=rule(18090,f);cid=begin(admin,tail);admin.change('confirm',cid)
                cid=row_change(wrong,'update',False,right);kernel(right,True);kernel(wrong,False)
                assert packet(f,proto,30002,18200) and packet(f,proto,30035,18202)
                assert not packet(f,proto,30034,18200) and not packet(f,proto,30003,18201)
                admin.change('rollback',cid);kernel(wrong,True)
                assert not packet(f,proto,30004,18200)
                row_change(wrong,'update',True,right)
                inv,row=locate(right)
                assert row['direction']=='route' and row['inputInterface']==ing and row['outputInterface']==eg and row['manageable']
                assert row['position']<locate(tail)[1]['position']
                admin.preview(dict(right,sourcePorts=[[30005+(1000 if f==6 else 0),30006+(1000 if f==6 else 0)]]),status=409)
                admin.preview(None,'disable',status=409)  # global cannot bypass route gate
                denied=dict(right,action='deny');rejected=dict(right,action='reject')
                row_change(right,'update',True,denied);kernel(denied,True);kernel(right,False)
                assert not packet(f,proto,30016,18200)
                row_change(denied,'update',True,rejected);kernel(rejected,True);kernel(denied,False)
                assert not packet(f,proto,30017,18200)
                row_change(rejected,'update',True,right);kernel(right,True);kernel(rejected,False)
                assert packet(f,proto,30018,18200)
                inv,row=locate(right)
                # Actual pair absence/forwarding off is read-only, not false availability.
                writekey(syskey(f,ing),0)
                assert not locate(right)[1]['manageable'];admin.preview(None,'delete',row['position'],status=409)
                writekey(syskey(f,ing),1)
                row_change(right,'rule-disable');kernel(right,False)
                state=snapshot();saved=DISABLED.read_bytes()
                assert not packet(f,proto,30005,18200)
                cid=row_change(right,'rule-enable',False);kernel(right,True)
                assert packet(f,proto,30006,18200)
                admin.change('rollback',cid);assert snapshot()==state and DISABLED.read_bytes()==saved
                if f==4 and proto=='tcp':
                    cid=row_change(right,'rule-enable',False);kernel(right,True);assert packet(f,proto,30007,18200)
                    try:
                        system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
                        assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
                        wait_for(lambda:not JOURNAL.exists(),125)
                        assert snapshot()==state and DISABLED.read_bytes()==saved
                        kernel(right,False);assert not packet(f,proto,30008,18200)
                    finally:system('systemctl','start','wallforge-agent.service','wallforge-api.service')
                    wait_for(lambda:system('curl','--cacert',CERT,'-fsS',BASE+'/api/health',check=False).returncode==0,30)
                    # Session leases are deliberately process-local and terminal.
                    admin.call('/api/auth/me',status=401)
                    admin.login('wf-safe-admin','admin',admin_password)
                    def route_ready():
                        code,data=admin.call('/api/host/firewall/rules',status=(200,503))
                        if code==503:
                            assert data.get('error')=='Safe Apply agent unavailable or response interrupted. Reconnect and check pending change; unconfirmed changes roll back.',data
                            return False
                        return True
                    wait_for(route_ready,30)
                    evidence('independent host timer restored routed dual preimage and transit blocked again with API/agent stopped')
                row_change(right,'rule-enable');kernel(right,True)
                assert locate(right)[1]['position']<locate(tail)[1]['position']
                row_change(right,'rule-disable');row_change(right,'rule-discard')
                row_change(tail,'delete');assert snapshot()==baseline and not DISABLED.exists() and live_forward_listing(f)==original_chain
        evidence('actual IPv4/IPv6 TCP/UDP FORWARD transit wrong-link/positive and adjacent negatives; protected/unknown/overlap, actual allow/deny/reject replacement, exact route kernel/non-tail/order/dual rollback/discard and no host default-route change')
    finally:
        for proc in servers:proc.terminate();proc.wait(timeout=10)
        for ns in (srcns,dstns):system('ip','netns','del',ns,check=False)
        for link in (ing,eg):system('ip','link','del',link,check=False)
        # Restore globals first (which may set per-link/default flags), then
        # each preexisting interface/default forwarding observation.
        for f in (4,6):writekey(syskey(f),preserved[syskey(f)])
        for key,value in preserved.items():
            if key not in (syskey(4),syskey(6)):writekey(key,value)
        assert all(readkey(k)==v for k,v in preserved.items()),'Fixture forwarding restore differs'
        fixture_set_route_live(preserved_stock)
        assert [system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]==default_routes
    assert snapshot()==baseline and not DISABLED.exists()


def annotation_browser_gate(baseline):
    """Native installed UI phase; only this disposable root fixture creates listeners.
    The runner temporarily relays private HTTPS, and must restore its exact preimage
    before signalling done. Product watchdog and session deadlines are unchanged."""
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and observe_route_stock_live()==ROUTE_STOCK_LIVE
    import select, stat
    browser_gate=pathlib.Path('/var/tmp/wf-p2c-browser-gate')
    browser_gate.mkdir(mode=0o700)
    ready_file=browser_gate/'ready';done_file=browser_gate/'done'
    def owned():
        return {f:[x for x in system('iptables' if f==4 else 'ip6tables','-S').stdout.splitlines()
                   if re.match(r'^-A ufw6?-user-(?:input|output|logging-input|logging-output|logging-forward) ',x)]
                for f in (4,6)}
    original=owned()
    config_paths=[pathlib.Path(x) for x in ('/etc/ufw/ufw.conf','/etc/default/ufw','/etc/ufw/sysctl.conf')]
    config={p:p.read_bytes() for p in config_paths}
    default_routes=[system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]
    forwarding={f:system('sysctl','-n','net.ipv4.ip_forward' if f==4 else 'net.ipv6.conf.all.forwarding').stdout for f in (4,6)}
    def link_forwarding():return {str(p):p.read_text() for f in (4,6) for p in pathlib.Path(f'/proc/sys/net/ipv{f}/conf').glob('*/forwarding')}
    links=link_forwarding()
    udp_server="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],18080))
print('ready',flush=True)
while True:
 data,address=s.recvfrom(1024)
 s.sendto(data,address)
"""
    servers=[]
    try:
        assert snapshot()==baseline and not JOURNAL.exists() and not DISABLED.exists()
        for af,host in ((socket.AF_INET,'198.18.0.1'),(socket.AF_INET6,'2001:db8:31::1')):
            proc=subprocess.Popen(['python3','-u','-c',udp_server,str(int(af)),host],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            servers.append(proc)
            udp_fixture_ready(proc,'P2C UDP fixture readiness')
        # TCP listeners are owned by the earlier established peer() fixture.
        ready_tmp=browser_gate/'ready.tmp';ready_tmp.write_text('READY\n');ready_tmp.replace(ready_file)
        wait_for(done_file.is_file,600) # coordination only; 90s rollback and session clocks unchanged
        info=done_file.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_size<=16
        assert done_file.read_text()=='PASS\n','Installed native P2C browser gate did not pass'
        assert snapshot()==baseline and owned()==original and not JOURNAL.exists() and not DISABLED.exists()
        assert all(p.read_bytes()==raw for p,raw in config.items())
        assert [system('ip','-4','route','show','default').stdout,system('ip','-6','route','show','default').stdout]==default_routes
        assert all(system('sysctl','-n','net.ipv4.ip_forward' if f==4 else 'net.ipv6.conf.all.forwarding').stdout==v for f,v in forwarding.items())
        assert link_forwarding()==links
        assert observe_route_stock_live()==ROUTE_STOCK_LIVE
        evidence('mandatory installed P2C browser gate completed with restored exact native host/logging/file/policy preimage before backend acceptance')
    finally:
        for proc in servers:
            proc.terminate();proc.wait(timeout=10)
        for name in ('ready','ready.tmp','done','done.tmp'):
            (browser_gate/name).unlink(missing_ok=True)
        browser_gate.rmdir()


def annotation_acceptance(admin,baseline):
    # All listeners/temporary direct drift are fixture-owned in disposable native VM.
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and observe_route_stock_live()==ROUTE_STOCK_LIVE
    import select
    def owned():
        return {f:[x for x in system('iptables' if f==4 else 'ip6tables','-S').stdout.splitlines()
                   if re.match(r'^-A ufw6?-user-(?:input|output|logging-input|logging-output|logging-forward) ',x)]
                for f in (4,6)}
    original=owned()
    def locate(target):
        inv=admin.call('/api/host/firewall/rules')
        return inv,next(r for r in inv['rules'] if r['rule']==target)
    def row_change(target,op,new=None,confirm=True):
        inv,row=locate(target)
        plan=admin.call(PREFIX+'preview',dict(operation=op,index=row['position'],rule=new,snapshot=inv['snapshot'],identity=row['identity']))
        cid=plan['changeId'];admin.change('apply',cid)
        if confirm:admin.change('confirm',cid)
        return cid
    def log_packets(f,direction):
        chain=('ufw' if f==4 else 'ufw6')+'-user-logging-'+direction
        lines=system('iptables' if f==4 else 'ip6tables','-L',chain,'-v','-x','-n').stdout.splitlines()
        return sum(int(p[0]) for line in lines if (p:=line.split()) and len(p)>2 and p[0].isdigit() and p[2]=='LOG')
    caps=admin.call('/api/host/firewall/rules')['ruleCapabilities']['annotationSelectors']
    print(json.dumps(dict(annotationDiscovery=caps,ownedHost=original)),flush=True)
    assert caps['available'] and caps['logModes']==['none','log','log-all'] and caps['commentMetadataOnly']
    for bad in (dict(rule(22),logMode='log',comment=None),dict(rule(),logMode='log',comment='delete'),
                dict(rule(),logMode='log',comment='x\n-y'),dict(rule(),logMode='log',comment='x'*97),
                dict(rule(),logMode='log',comment='x;id'),dict(rule(),logMode='invalid',comment=None),
                dict(rule(),protocol='any',logMode='log',comment=None),dict(rule(),logMode='log')):
        admin.preview(bad,status=409)
    assert snapshot()==baseline and not JOURNAL.exists()
    # Direct live-only logging body is not overwritten by unrelated host edits.
    direct=['iptables','-A','ufw-user-logging-input','-p','tcp','--dport','18399','-j','RETURN']
    system(*direct)
    try:
        admin.preview(rule(18081),status=409)
        admin.preview(dict(rule(),logMode='log',comment='Fixture 1'),status=409)
        assert not JOURNAL.exists() and snapshot()==baseline
    finally:system(direct[0],'-D',*direct[2:])
    # A bare RETURN is not safely distinguishable from a global-off sentinel
    # without exact global policy qualification. On low, even an apparently
    # harmless direct RETURN (including duplicates) must block regular preview.
    bare=['iptables','-A','ufw-user-logging-input','-j','RETURN']
    system(*bare);system(*bare)
    try:
        admin.preview(rule(18081),status=409)
        admin.preview(dict(rule(),logMode='log',comment='Fixture 1'),status=409)
        assert not JOURNAL.exists() and snapshot()==baseline
        assert system('iptables','-S','ufw-user-logging-input').stdout.count('-A ufw-user-logging-input -j RETURN')==2
    finally:
        system(bare[0],'-D',*bare[2:]);system(bare[0],'-D',*bare[2:])
    # Plain legacy pending mutation also cannot erase a newly inserted
    # bare RETURN in either the automatic or explicit recovery path.
    cid=begin(admin,rule(18081));old_after_live=owned()
    system(*bare)
    try:
        admin.change('rollback',cid,status=409)
        assert JOURNAL.exists() and snapshot()==baseline and json.loads(JOURNAL.read_text())['unexpectedAnnotationDrift']
        assert '-A ufw-user-logging-input -j RETURN' in system('iptables','-S','ufw-user-logging-input').stdout
    finally:system(bare[0],'-D',*bare[2:])
    # Stronger combined sticky guard: returning the old live afterimage
    # is not permission to confirm or automatically reload.
    assert owned()==old_after_live
    deadline=json.loads(JOURNAL.read_text())['deadline'];assert time.monotonic()<deadline
    refusal=admin.change('confirm',cid,status=409)
    assert refusal['error']=='Unexpected annotation drift requires recovery; confirmation refused while journal is retained.',refusal
    assert time.monotonic()<deadline and JOURNAL.exists()
    admin.change('rollback',cid,status=409)
    assert snapshot()==baseline and owned()==old_after_live and JOURNAL.exists() and json.loads(JOURNAL.read_text())['unexpectedAnnotationDrift']
    # Explicit disposable console remediation only, exact baseline proof.
    system('ufw','reload');assert snapshot()==baseline and owned()==original
    admin.change('rollback',cid)
    assert snapshot()==baseline and owned()==original and not JOURNAL.exists()
    evidence('actual legacy pending live-only bare RETURN drift sticky; old live afterimage with durable baseline, confirm and automatic reload refused until explicit exact console preimage')
    cid=begin(admin,rule(18081))
    original_pending_after={p:p.read_bytes() for p in RULEFILES};after_hash=snapshot()
    external=['iptables','-C','ufw-user-input','-p','tcp','-s','198.18.0.2/32','--dport','18398','-j','ACCEPT']
    system('ufw','allow','in','proto','tcp','from','198.18.0.2/32','to','0.0.0.0/0','port','18398','comment','external only!')
    assert system(*external,check=False).returncode==0
    admin.change('rollback',cid,status=409)
    assert snapshot()==baseline and JOURNAL.exists() and json.loads(JOURNAL.read_text())['unexpectedAnnotationDrift']
    # The durable snapshot no longer contains the comment, but the sticky
    # journal prevents even a retry from erasing unqualified live rules.
    admin.change('rollback',cid,status=409)
    assert snapshot()==baseline and JOURNAL.exists() and system(*external,check=False).returncode==0
    # Even explicitly restoring the old matching afterimage during the
    # confirmation window may not clear the sticky recovery-only journal.
    for path,raw in original_pending_after.items():path.write_bytes(raw)
    system('ufw','reload')  # Explicit disposable fixture local-console action.
    assert snapshot()==after_hash and time.monotonic()<json.loads(JOURNAL.read_text())['deadline']
    admin.change('confirm',cid,status=409)
    assert JOURNAL.exists() and json.loads(JOURNAL.read_text())['unexpectedAnnotationDrift']
    admin.change('rollback',cid,status=409)
    assert snapshot()==baseline and JOURNAL.exists()
    system('ufw','reload')  # Explicit disposable fixture local-console recovery.
    assert snapshot()==baseline and owned()==original and system(*external,check=False).returncode==1
    admin.change('rollback',cid)
    assert not JOURNAL.exists() and snapshot()==baseline and owned()==original
    evidence('ordinary pending external comment-only drift retains sticky journal across retry; no live reload until fixture console restores exact owned preimage')
    # Pre-existing loglevel change (disk only) fails closed; no global policy write.
    config=pathlib.Path('/etc/ufw/ufw.conf');config_bytes=config.read_bytes();assert b'LOGLEVEL=low' in config_bytes
    try:
        config.write_bytes(config_bytes.replace(b'LOGLEVEL=low',b'LOGLEVEL=high'))
        assert not admin.call('/api/host/firewall/rules')['ruleCapabilities']['annotationSelectors']['available']
        admin.preview(dict(rule(),logMode='log-all',comment=None),status=409)
        assert snapshot()==baseline
    finally:config.write_bytes(config_bytes)
    udp_server="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.bind((sys.argv[2],int(sys.argv[3])))
print('ready',flush=True)
while True:
 data,address=s.recvfrom(1024)
 s.sendto(data,address)
"""
    udp_client="""import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM)
s.settimeout(1.5)
s.sendto(b'annotation-fixture',(sys.argv[2],int(sys.argv[3])))
assert s.recvfrom(1024)[0]==b'annotation-fixture'
"""
    servers=[]
    try:
        for f,af,host,peer in ((4,socket.AF_INET,'198.18.0.1','198.18.0.2'),(6,socket.AF_INET6,'2001:db8:31::1','2001:db8:31::2')):
            for proto in ('tcp','udp'):
                port=18080
                def packet():
                    if proto=='tcp':return probe(f,port)
                    x=system('ip','netns','exec','wf-peer','python3','-c',udp_client,str(int(af)),host,str(port),check=False)
                    assert x.returncode==0 or ('TimeoutError' in x.stderr or 'ConnectionRefusedError' in x.stderr),x.stderr
                    return x.returncode==0
                if proto=='udp':
                    proc=subprocess.Popen(['python3','-u','-c',udp_server,str(int(af)),host,str(port)],
                                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);servers.append(proc)
                    udp_fixture_ready(proc,'native probe UDP fixture readiness')
                assert not packet()
                r=dict(rule(port,f),protocol=proto,logMode='log',comment='Rule 42 - سلام')
                cid=begin(admin,r);assert packet() and log_packets(f,'input')>0
                admin.change('confirm',cid)
                inv,row=locate(r);assert row['manageable']
                assert any('Rule 42 - سلام' in line and '(log)' in line for line in admin.rules())
                tail=rule(18082,f);cid=begin(admin,tail);admin.change('confirm',cid)
                enabled_hash=snapshot();enabled_live=owned()
                replacement=dict(r,logMode='log-all',comment='Changed 43')
                cid=row_change(r,'update',new=replacement,confirm=False)
                assert packet() and log_packets(f,'input')>0
                assert locate(replacement)[1]['position']<locate(tail)[1]['position']
                admin.change('rollback',cid);assert snapshot()==enabled_hash and owned()==enabled_live and packet()
                cid=row_change(r,'update',new=replacement);assert packet()
                deny=dict(replacement,action='deny')
                row_change(replacement,'update',new=deny);assert not packet() and log_packets(f,'input')>0
                row_change(deny,'update',new=replacement)
                row_change(replacement,'rule-disable')
                assert not packet()
                disabled_hash=snapshot();disabled_bytes=DISABLED.read_bytes();disabled_live=owned()
                cid=row_change(replacement,'rule-enable',confirm=False);assert packet()
                admin.change('rollback',cid)
                assert snapshot()==disabled_hash and DISABLED.read_bytes()==disabled_bytes and owned()==disabled_live and not packet()
                row_change(replacement,'rule-enable');assert packet()
                row_change(replacement,'delete');assert not packet()
                row_change(tail,'delete');assert snapshot()==baseline and owned()==original and not DISABLED.exists()
        evidence('actual IPv4/IPv6 TCP/UDP annotated INPUT allow and deny packet/log counters, Unicode metadata, non-tail log-mode replacement and exact chain/file/disabled rollback')
        # Comment-only scoped output: kernel traffic decisions unchanged except
        # explicit bounded deny. Verify outbound active logging with separately
        # reachable peer TCP server and protected source/destination selectors.
        for f,host,peer in ((4,'198.18.0.1','198.18.0.2'),(6,'2001:db8:31::1','2001:db8:31::2')):
            proc=subprocess.Popen(['ip','netns','exec','wf-peer','python3','-m','http.server','18302','--bind',peer],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True);servers.append(proc)
            time.sleep(.5);assert proc.poll() is None
            def outgoing(src):
                url='http://'+(peer if f==4 else '['+peer+']')+':18302/'
                x=system('curl','--noproxy','*','--interface',host,'--local-port',str(src),'--max-time','2','-fsS',url,check=False)
                assert x.returncode in (0,7,28),(x.returncode,x.stderr)
                return x.returncode==0
            offset=0 if f==4 else 100
            assert outgoing(31300+offset)
            r=dict(rule(18302,f),source=rule(18302,f)['destination'],destination=rule(18302,f)['source'],action='deny',
                   portStart=None,portEnd=None,sourcePorts=[[31301+offset,31303+offset]],destinationPorts=[[18302,18302]],
                   direction='out',interface='wf-veth',logMode='log-all',comment='Output fixture')
            cid=begin(admin,r);assert not outgoing(31301+offset) and log_packets(f,'output')>0 and outgoing(31304+offset)
            admin.change('confirm',cid)
            row_change(r,'delete');assert snapshot()==baseline and owned()==original
        evidence('actual both-family annotated scoped OUTPUT deny and adjacent source-port allowed, live logging counters and exact removal')
        # Pending live-only logging drift must retain the exact durable preimage
        # and journal, not erase an unpreviewed direct external entry.
        r=dict(rule(),logMode='log-all',comment='Rollback fixture')
        cid=begin(admin,r)
        system(*direct)
        try:
            admin.change('rollback',cid,status=409)
            assert JOURNAL.exists() and snapshot()==baseline and '18399' in system('iptables','-S','ufw-user-logging-input').stdout
        finally:system(direct[0],'-D',*direct[2:])
        admin.change('rollback',cid);assert snapshot()==baseline and owned()==original and not JOURNAL.exists()
        cid=begin(admin,r);assert probe()
        system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
        try:
            assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
            wait_for(lambda:not JOURNAL.exists(),125)
            assert snapshot()==baseline and owned()==original and not probe()
        finally:system('systemctl','start','wallforge-agent.service','wallforge-api.service')
        wait_for(lambda:system('curl','--cacert',CERT,'-fsS',BASE+'/api/health',check=False).returncode==0,30)
        evidence('annotation stock policy and direct live logging drift fail closed; independent host timer restores exact owned host/logging image and packet baseline')
    finally:
        for proc in servers:
            proc.terminate();proc.wait(timeout=10)
    assert snapshot()==baseline and owned()==original and not JOURNAL.exists() and not DISABLED.exists()



BOOT_ROUTE_LINKS=(('wf-boot-in','wf-boot-ip'),('wf-boot-out','wf-boot-op'))
BOOT_ROUTE_FORWARD=pathlib.Path('/var/tmp/wf-safe-route-boot-forward.json')


def prepare_boot_route_fixture():
    # Disposable VM only. Preserve all preexisting IPv4 forwarding flags.
    previous={'net.ipv4.ip_forward':system('sysctl','-n','net.ipv4.ip_forward').stdout.strip()}
    for path in pathlib.Path('/proc/sys/net/ipv4/conf').iterdir():
        key=f'net.ipv4.conf.{path.name}.forwarding'
        previous[key]=system('sysctl','-n',key).stdout.strip()
    stock=observe_route_stock_live();assert stock==ROUTE_STOCK_LIVE
    BOOT_ROUTE_FORWARD.write_text(json.dumps(dict(forwarding=previous,stock=stock)))
    enable_boot_route_fixture()


def enable_boot_route_fixture():
    for name,peer in BOOT_ROUTE_LINKS:
        system('ip','link','add',name,'type','veth','peer','name',peer)
        system('ip','link','set',name,'up');system('ip','link','set',peer,'up')
    system('sysctl','-w','net.ipv4.ip_forward=1')
    for name,_ in BOOT_ROUTE_LINKS:system('sysctl','-w',f'net.ipv4.conf.{name}.forwarding=1')
    fixture_set_route_live(ROUTE_STOCK_LIVE)


def restore_boot_route_fixture():
    for name,_ in BOOT_ROUTE_LINKS:system('ip','link','del',name,check=False)
    saved=json.loads(BOOT_ROUTE_FORWARD.read_text());previous=saved['forwarding']
    system('sysctl','-w','net.ipv4.ip_forward='+previous['net.ipv4.ip_forward'])
    for key,value in previous.items():
        if key=='net.ipv4.ip_forward':continue
        # wf-veth belongs to an earlier transient test network and does not
        # survive reboot. Restore only preexisting links that still exist.
        if key.startswith('net.ipv4.conf.'):
            name=key[len('net.ipv4.conf.'):-len('.forwarding')]
            if not (pathlib.Path('/proc/sys/net/ipv4/conf')/name).exists():continue
        system('sysctl','-w',key+'='+value)
    assert system('sysctl','-n','net.ipv4.ip_forward').stdout.strip()==previous['net.ipv4.ip_forward']
    fixture_set_route_live(saved['stock'])



def setup_and_validate():
    assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1', 'Only use in isolated CI guest.'
    processes=network_setup();retain_boot_route=False
    try:
        before=snapshot();assert not probe() and not probe(6);evidence('real IPv4 and IPv6 ingress blocked initially')
        admin=Client();admin_password=admin.login('wf-safe-admin','admin');viewer=Client();viewer.login('wf-safe-view','viewer')
        Client().call(PREFIX+'pending',status=401)
        viewer.call(PREFIX+'pending',status=403)
        viewer.call(PREFIX+'history',status=403)
        viewer.preview(rule(),status=403)
        admin.call(PREFIX+'preview',{'operation':'create','index':None,'rule':rule()},status=400,csrf=False)
        for op in ('apply','confirm','rollback'):viewer.change(op,'a'*48,status=403)
        direct=system('sudo','-u','wf-safe-view','python3','-c','import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/wallforge-agent/control.sock")',check=False)
        assert direct.returncode!=0 and 'PermissionError' in direct.stderr
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as peer:
            peer.connect('/run/wallforge-agent/control.sock');peer.settimeout(3)
            assert 'Unauthorized agent peer' in peer.recv(4096).decode()
        evidence('anonymous/viewer/CSRF and direct socket UID boundaries')
        system('passwd','-l','wf-safe-admin')
        try:
            admin.preview(rule(),status=401) # new server lease revoked before dispatch
            admin.call('/api/host/firewall/framework-provenance',status=401)
            # Prove the original independent root-agent guard still rejects a
            # direct request from its exact authorized unprivileged peer UID.
            direct=system('sudo','-u','wallforge-api','python3','-c',
                'import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("/run/wallforge-agent/control.sock"); s.sendall(sys.stdin.buffer.read()); print(s.makefile("rb").readline(4096).decode().strip()); s.close()',
                input=json.dumps({'op':'preview','actor':'wf-safe-admin','request':{'operation':'create','index':None,'rule':rule()}})+'\n')
            assert json.loads(direct.stdout)=={'ok':False,'error':'Administrator account is locked or unavailable.'}
            direct_framework=system('sudo','-u','wallforge-api','python3','-c',
                'import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("/run/wallforge-agent/control.sock"); s.sendall(sys.stdin.buffer.read()); print(s.makefile("rb").readline(4096).decode().strip()); s.close()',
                input=json.dumps({'op':'firewall-framework-provenance','actor':'wf-safe-admin'})+'\n')
            assert json.loads(direct_framework.stdout)=={'ok':False,'error':'Administrator account is locked or unavailable.'}
            assert snapshot()==before and not JOURNAL.exists()
        finally:system('passwd','-u','wf-safe-admin')
        admin.call('/api/auth/me',status=401);admin.login('wf-safe-admin','admin',admin_password)
        evidence('API locked account revokes session, unlock cannot revive it; independent root agent exact locked-peer guard and unchanged preimage')
        admin.preview(rule(22),status=409);admin.preview(rule(5443),status=409)
        admin.preview(dict(rule(),source='198.18.0.2;id'),status=409)
        Client().call('/api/host/firewall/rules',status=401)
        viewer.call('/api/host/firewall/rules',status=403)
        inventory=admin.call('/api/host/firewall/rules')
        assert len(inventory['rules'])==len(admin.rules()) and inventory['rules'][0]['protected']
        assert inventory['toggleSupported'] is True
        admin.call(PREFIX+'preview',dict(operation='delete',index=1,rule=None),status=409)
        admin.call(PREFIX+'preview',dict(operation='delete',index=1,rule=None,snapshot=inventory['snapshot'],identity='0'*64),status=409)
        admin.preview(None,'delete',1,status=409);assert snapshot()==before
        evidence('protected ports, protected rule and invalid input rejected without mutation')
        status_details_acceptance(admin,viewer,before)
        framework_provenance_acceptance(admin,viewer,before)
        application_profiles_acceptance(admin,viewer,before)
        # Explicit independent phase login at exact no-pending baseline;
        # ordinary fixture reads do not extend the real inactivity lease.
        assert snapshot()==before and not JOURNAL.exists() and not DISABLED.exists()
        admin.login('wf-safe-admin','admin',admin_password)
        single_profile_rule_acceptance(admin,before,admin_password)
        # External UFW edits deliberately use fixed benign disposable test ports.
        # This explicit-source IPv6 projection may omit (v6) beside its port.
        system('ufw','allow','in','proto','tcp','from','2001:db8:31::2','to','::/0','port','18092')
        system('ufw','allow','in','proto','tcp','from','198.18.0.2','to','0.0.0.0/0','port','18093','comment','fixture-only!')
        table=admin.call('/api/host/firewall/rules')
        ipv6=next(r for r in table['rules'] if r['rule'] and r['rule']['portStart']==18092)
        assert ipv6['family']=='ipv6' and ipv6['rule']['source']=='2001:db8:31::2/128' and ipv6['rule']['destination']=='::/0'
        comment=next(r for r in table['rules'] if r['raw'] and 'fixture-only' in r['raw'])
        assert not comment['manageable'] and comment['protected'] and comment['rule'] is None
        admin.preview(dict(rule(),protocol='gre',portStart=None,portEnd=None),status=409)
        admin.call(PREFIX+'preview',dict(operation='delete',index=comment['position'],rule=None,snapshot=table['snapshot'],identity=comment['identity']),status=409)
        system('ufw','allow','in','proto','udp','from','198.18.0.2','to','0.0.0.0/0','port','18094')
        admin.call(PREFIX+'preview',dict(operation='delete',index=ipv6['position'],rule=None,snapshot=table['snapshot'],identity=ipv6['identity']),status=409)
        for port in (18094,18093,18092):
            idx=next(i for i,line in enumerate(admin.rules(),1) if str(port) in line)
            system('ufw','--force','delete',str(idx))
        assert snapshot()==before
        evidence('authoritative explicit IPv6 source, annotated rule read-only, stale row identity after external drift, exact baseline')
        second=Client();second.login('wf-safe-second','admin')
        plans=[admin.preview(rule()),second.preview(rule(18081))]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(c.change,'apply',plan['changeId'],(200,409)) for c,plan in zip([admin,second],plans)]
            results=[future.result() for future in futures]
        assert sorted(x[0] for x in results)==[200,409],results
        pending=admin.pending();assert pending['pending'];[admin,second][next(i for i,x in enumerate(results) if x[0]==409)].change('rollback',pending['changeId']);assert snapshot()==before
        evidence('concurrent administrators contend safely; exactly one pending, another admin can roll back')
        cid=begin(admin,rule());assert probe(expected=True) and not probe(6)
        pending=admin.pending();assert pending['changeId']==cid and {22,5443}<=set(pending['protectedPorts']);admin.preview(rule(18081),status=409)
        admin.change('confirm',cid);assert not JOURNAL.exists() and probe();evidence('IPv4 create, one pending change, explicit confirmation')
        idx=next(i for i,line in enumerate(admin.rules(),1) if '18080/tcp' in line and '(v6)' not in line)
        plan=admin.preview(rule(18081),'update',idx);admin.change('apply',plan['changeId'])
        assert not probe() and probe(port=18081,expected=True);admin.change('rollback',plan['changeId']);assert probe() and not probe(port=18081)
        evidence('real IPv4 update and explicit rollback')
        plan=admin.preview(None,'delete',idx);admin.change('apply',plan['changeId']);assert not probe();admin.change('confirm',plan['changeId']);assert snapshot()==before
        evidence('real IPv4 delete and confirm; original rule files restored')
        cid=begin(admin,rule(family=6));assert probe(6,expected=True) and not probe();admin.change('rollback',cid);assert not probe(6) and snapshot()==before
        evidence('IPv6 create and rollback; independent IPv4 unchanged')
        cid=begin(admin,rule(family=6));admin.change('confirm',cid)
        idx6=next(i for i,line in enumerate(admin.rules(),1) if '18080/tcp' in line and '2001:db8:31::' in line)
        plan=admin.preview(rule(18081,6),'update',idx6);admin.change('apply',plan['changeId']);assert probe(6,18081,expected=True) and not probe(6);admin.change('confirm',plan['changeId'])
        idx6=next(i for i,line in enumerate(admin.rules(),1) if '18081/tcp' in line and '2001:db8:31::' in line)
        plan=admin.preview(None,'delete',idx6);admin.change('apply',plan['changeId']);assert not probe(6,18081);admin.change('confirm',plan['changeId'])
        assert snapshot()==before;evidence('real IPv6 replace and delete confirmed')
        spec=__import__('importlib.util',fromlist=['spec_from_file_location']).spec_from_file_location('ufw_format',pathlib.Path(__file__).with_name('ufw-native-protocol-format.py'))
        fmt=__import__('importlib.util',fromlist=['module_from_spec']).module_from_spec(spec);spec.loader.exec_module(fmt);fmt.validate()
        expanded_protocol_acceptance(admin,before)
        typed_ports_acceptance(admin,before)
        assert snapshot()==before and not JOURNAL.exists() and not DISABLED.exists()
        admin.login('wf-safe-admin','admin',admin_password)
        host_direction_acceptance(admin,before,admin_password)
        assert snapshot()==before and not JOURNAL.exists() and not DISABLED.exists()
        admin.login('wf-safe-admin','admin',admin_password)
        routed_forwarding_acceptance(admin,before,admin_password)
        # Native installed browser joins stock host/peer fixture before P2C backend mutations.
        if os.environ.get('WALLFORGE_P2C_BROWSER_GATE')=='1':
            annotation_browser_gate(before)
        # Fresh real PAM auth for this separate long phase, not a bypass or timeout change.
        annotation_admin=Client();annotation_admin.login('wf-annotation-admin','admin')
        annotation_acceptance(annotation_admin,before)
        admin=Client();admin.login('wf-safe-admin','admin',password=admin_password)
        # Exact two-part state and actual reachability for independent IPv4/IPv6 rules.
        for f in (4,6):
            for port in (18080,18081):
                cid=begin(admin,rule(port,f));admin.change('confirm',cid);assert probe(f,port,expected=True)
        enabled_snapshot=snapshot()
        original_order=admin.rules()
        for f in (4,6):
            admin.row_change('rule-disable',18080,f)
            assert not probe(f,18080) and probe(f,18081,expected=True)
        disabled_snapshot=snapshot();disabled_bytes=DISABLED.read_bytes()
        assert DISABLED.stat().st_uid==0 and DISABLED.stat().st_mode&0o777==0o600
        table=admin.call('/api/host/firewall/rules')
        assert len([r for r in table['rules'] if not r['enabled']])==2
        assert all(r['position'] is None for r in table['rules'] if not r['enabled'])
        admin.preview(None,'disable',status=409)  # not the global switch
        # A stale external edit blocks desired-state operations; never silently reinsert.
        system('ufw','allow','in','proto','udp','from','198.18.0.2','to','0.0.0.0/0','port','18094')
        admin.call('/api/host/firewall/rules',status=409);admin.preview(rule(18090),status=409)
        idx=next(i for i,line in enumerate(admin.rules(),1) if '18094' in line)
        system('ufw','--force','delete',str(idx))
        assert snapshot()==disabled_snapshot and DISABLED.read_bytes()==disabled_bytes
        # Explicit pending enable rollback restores both exact files and disabled state.
        cid=admin.row_change('rule-enable',18080,4,confirm=False);assert probe(4,18080,expected=True)
        pending=admin.pending();assert pending['operation']=='rule-enable' and pending['selectedRule']==rule(18080,4) and pending['desiredTransition']=={'before':'disabled','after':'active'} and 'disabledBefore' not in pending
        admin.change('rollback',cid);assert snapshot()==disabled_snapshot and DISABLED.read_bytes()==disabled_bytes and not probe(4,18080)
        cid=admin.row_change('rule-enable',18080,6,confirm=False);assert probe(6,18080,expected=True)
        try:
            system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
            assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
            wait_for(lambda:not JOURNAL.exists(),125)
            assert snapshot()==disabled_snapshot and DISABLED.read_bytes()==disabled_bytes and not probe(6,18080)
        finally:
            system('systemctl','start','wallforge-agent.service','wallforge-api.service')
        wait_for(lambda:system('curl','--cacert',CERT,'-fsS',BASE+'/api/health',check=False).returncode==0,30)
        evidence('independent host timer restores exact UFW and disabled desired state with API/agent stopped')
        admin.call('/api/auth/me',status=401);admin.login('wf-safe-admin','admin',admin_password)
        evidence('API process restart invalidates old cookie; new genuine PAM sign-in required')
        # Re-enable inserts before remaining family rule, not at arbitrary tail.
        for f in (6,4):
            admin.row_change('rule-enable',18080,f);assert probe(f,18080,expected=True)
        assert not DISABLED.exists() and snapshot()==enabled_snapshot and admin.rules()==original_order
        for port in (18081,18080):
            for f in (6,4):
                row=next(r for r in admin.call('/api/host/firewall/rules')['rules'] if r['rule'] and r['rule']['portStart']==port and r['rule']['family']==f)
                cid=admin.preview(None,'delete',row['position'])['changeId'];admin.change('apply',cid);admin.change('confirm',cid)
        assert snapshot()==before
        evidence('real IPv4/IPv6 individual disable, multiple desired positions, fail-closed external drift, exact dual rollback and re-enable original order')
        cid=begin(admin,rule());assert probe();system('systemctl','restart','wallforge-agent.service')
        wait_for(lambda:not JOURNAL.exists(),30);assert snapshot()==before and not probe();evidence('agent restart restores unconfirmed snapshot')
        cid=begin(admin,rule());assert probe();system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
        assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
        wait_for(lambda:not JOURNAL.exists(),125);assert snapshot()==before and not probe()
        system('systemctl','start','wallforge-agent.service','wallforge-api.service')
        wait_for(lambda:system('curl','--cacert',CERT,'-fsS',BASE+'/api/health',check=False).returncode==0,30)
        evidence('independent host timer restores after API and agent stop/browser disconnect')
        admin.call('/api/auth/me',status=401);admin.login('wf-safe-admin','admin',admin_password)
        cid=begin(admin,rule());assert probe()
        # Revocation must prevent privileged confirmation; still roll back through host watchdog.
        system('gpasswd','-d','wf-safe-admin','wallforge-admin');admin.change('confirm',cid,status=401)
        system('usermod','-aG','wallforge-admin','wf-safe-admin')
        admin.call('/api/auth/me',status=401)
        system('systemctl','restart','wallforge-agent.service');wait_for(lambda:not JOURNAL.exists(),30)
        assert snapshot()==before; evidence('live group revocation denies confirmation, then restart recovers')
        # Persist an unconfirmed change for separate CI reboot validation (new credentials; fresh session).
        fresh=Client();fresh.login('wf-reboot-admin','admin')
        cid=begin(fresh,rule());fresh.change('confirm',cid)
        fresh.row_change('rule-disable',18080);assert not probe() and snapshot()==before
        # Retain legacy, typed P1, and scoped P2 desired rows together.
        # Reboot while routed FORWARD re-enable is pending: all exact
        # records must return before UFW starts, no automatic insertion.
        typed=dict(rule(),portStart=None,portEnd=None,sourcePorts=[[23200,23209]],destinationPorts=[[18082,18082],[18083,18083]])
        scoped=dict(typed,action='deny',source=typed['destination'],destination=typed['source'],direction='out',interface=None)
        def new_reboot_op(target,op,commit=True):
            inv=fresh.call('/api/host/firewall/rules')
            row=next(x for x in inv['rules'] if x['rule']==target)
            plan=fresh.call(PREFIX+'preview',dict(operation=op,index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
            cid=plan['changeId'];fresh.change('apply',cid)
            if commit:fresh.change('confirm',cid)
        annotated=dict(rule(18081,6),logMode='log-all',comment='Reboot annotation - سلام')
        for target in (typed,scoped,annotated):
            cid=begin(fresh,target);fresh.change('confirm',cid);new_reboot_op(target,'rule-disable')
        prepare_boot_route_fixture()
        routed=dict(family=4,action='allow',protocol='tcp',source='198.18.42.2/32',destination='198.18.43.2/32',
                    portStart=None,portEnd=None,sourcePorts=[[31000,31009]],destinationPorts=[[18200,18200],[18202,18202]],
                    direction='route',interface=None,inputInterface='wf-boot-in',outputInterface='wf-boot-out')
        cid=begin(fresh,routed);fresh.change('confirm',cid);new_reboot_op(routed,'rule-disable')
        assert snapshot()==before
        saved=hashlib.sha256(DISABLED.read_bytes()).hexdigest()
        pathlib.Path('/var/tmp/wf-safe-disabled-reboot.sha256').write_text(saved)
        pathlib.Path('/var/tmp/wf-safe-typed-reboot.json').write_text(json.dumps(typed))
        pathlib.Path('/var/tmp/wf-safe-scoped-reboot.json').write_text(json.dumps(scoped))
        pathlib.Path('/var/tmp/wf-safe-annotated-reboot.json').write_text(json.dumps(annotated))
        pathlib.Path('/var/tmp/wf-safe-routed-reboot.json').write_text(json.dumps(routed))
        new_reboot_op(routed,'rule-enable',False)
        args=['iptables','-C','ufw-user-forward','-i','wf-boot-in','-o','wf-boot-out','-p','tcp','-m','multiport','--dports','18200,18202','-m','multiport','--sports','31000:31009',
              '-s',routed['source'],'-d',routed['destination'],'-j','ACCEPT']
        assert system(*args,check=False).returncode==0
        assert DISABLED.exists() and not probe()
        pathlib.Path('/var/tmp/wf-safe-reboot-baseline.json').write_text(json.dumps(before))
        assert JOURNAL.exists();retain_boot_route=True
        evidence('durable pending routed FORWARD re-enable with mixed legacy/P1/P2A/P2B/P2C disabled state preimage ready for reboot test')

    finally:
        if BOOT_ROUTE_FORWARD.exists() and not retain_boot_route:restore_boot_route_fixture()
        for proc in processes:proc.terminate();proc.wait(timeout=10)
        system('ip','netns','del','wf-peer',check=False)
        system('ip','link','del','wf-veth',check=False)


def post_reboot():
    before=json.loads(pathlib.Path('/var/tmp/wf-safe-reboot-baseline.json').read_text())
    wait_for(lambda:not JOURNAL.exists(),60)
    assert snapshot()==before
    assert '18080' not in system('ufw','status','numbered').stdout
    assert 'boot-preimage-restored' in system('journalctl','-b','-u','wallforge-boot-recovery.service','--no-pager').stdout
    audit_file=pathlib.Path('/var/lib/wallforge-agent/audit.ndjson')
    assert audit_file.stat().st_uid==0 and audit_file.stat().st_mode&0o777==0o600
    records=[json.loads(line) for line in audit_file.read_text().splitlines()]
    assert any(item['event']=='boot-preimage-restored' for item in records) and any(item['event']=='confirmed' for item in records)
    evidence('persistent root-owned firewall audit survived native reboot')
    evidence('native reboot restores durable pending snapshot and SSH remains reachable')
    assert hashlib.sha256(DISABLED.read_bytes()).hexdigest()==pathlib.Path('/var/tmp/wf-safe-disabled-reboot.sha256').read_text()
    c=Client();c.login('wf-disabled-reboot-check','admin')
    row=next(r for r in c.call('/api/host/firewall/rules')['rules'] if r['rule'] and r['rule']['portStart']==18080)
    assert not row['enabled'] and row['position'] is None
    cid=c.row_change('rule-discard',18080,confirm=False)
    pending=c.pending();assert pending['operation']=='rule-discard' and pending['selectedRule']==rule() and pending['desiredTransition']=={'before':'disabled','after':'absent'} and pending['before']==pending['after']
    c.change('confirm',cid);assert DISABLED.exists() and snapshot()==before
    for kind in ('typed','scoped','annotated'):
        target=json.loads(pathlib.Path('/var/tmp/wf-safe-'+kind+'-reboot.json').read_text())
        inv=c.call('/api/host/firewall/rules')
        row=next(x for x in inv['rules'] if x['rule']==target)
        assert not row['enabled'] and row['position'] is None
        plan=c.call(PREFIX+'preview',dict(operation='rule-discard',index=None,rule=None,snapshot=inv['snapshot'],identity=row['identity']))
        cid=plan['changeId'];c.change('apply',cid)
        pending=c.pending();assert pending['selectedRule']==target and pending['before']==pending['after']
        c.change('confirm',cid);assert snapshot()==before
    routed=json.loads(pathlib.Path('/var/tmp/wf-safe-routed-reboot.json').read_text())
    inv=c.call('/api/host/firewall/rules');row=next(x for x in inv['rules'] if x['rule']==routed)
    assert not row['enabled'] and not row['manageable'] and row['position'] is None
    c.call(PREFIX+'preview',dict(operation='rule-discard',index=None,rule=None,snapshot=inv['snapshot'],identity=row['identity']),status=409)
    try:
        # Only the disposable fixture re-establishes the exact names and
        # previously-required forwarding for explicit desired-state discard.
        enable_boot_route_fixture()
        inv=c.call('/api/host/firewall/rules');row=next(x for x in inv['rules'] if x['rule']==routed)
        assert not row['enabled'] and row['manageable']
        plan=c.call(PREFIX+'preview',dict(operation='rule-discard',index=None,rule=None,snapshot=inv['snapshot'],identity=row['identity']))
        cid=plan['changeId'];c.change('apply',cid);pending=c.pending()
        assert pending['selectedRule']==routed and pending['before']==pending['after']
        c.change('confirm',cid)
    finally:restore_boot_route_fixture()
    assert not DISABLED.exists() and snapshot()==before
    evidence('native reboot restores byte-exact mixed legacy/P1/P2A/P2B/P2C disabled state without reinserting routed rule or enabling forwarding; missing-link read-only and explicit fixture-only discard unchanged active UFW')



def memory_kib(pid):
    raw=pathlib.Path(f'/proc/{pid}/smaps_rollup').read_text()
    def read(key):return int(re.search(r'^'+key+r':\s+(\d+) kB',raw,re.M)[1])
    return {'pssKiB':read('Pss'),'privateDirtyKiB':read('Private_Dirty'),'rssKiB':read('Rss')}


def performance():
    # On a disposable native VM; authenticated read/UI API/agent status repeatedly, no firewall changes.
    c=Client();c.login('wf-perf-admin','admin')
    apid=int(system('systemctl','show','wallforge-api','-p','MainPID','--value').stdout)
    agentpid=int(system('systemctl','show','wallforge-agent','-p','MainPID','--value').stdout)
    samples=[];latencies={};count=0;mutation_ms=[];baseline=snapshot()
    routes=['/api/health','/api/auth/me','/api/host/users','/api/audit',PREFIX+'pending',PREFIX+'history','/api/host/firewall']
    for wave in range(7):
        start=time.monotonic();cid=begin(c,rule());c.change('rollback',cid)
        assert snapshot()==baseline and not JOURNAL.exists()
        mutation_ms.append((time.monotonic()-start)*1000)
        for _ in range(25):
            for path in routes:
                start=time.monotonic();c.call(path);ms=(time.monotonic()-start)*1000
                if wave>0:latencies.setdefault(path,[]).append(ms);count+=1
        time.sleep(3)
        assert int(system('systemctl','show','wallforge-api','-p','MainPID','--value').stdout)==apid
        assert int(system('systemctl','show','wallforge-agent','-p','MainPID','--value').stdout)==agentpid
        samples.append({'wave':wave,'api':memory_kib(apid),'agent':memory_kib(agentpid)})
    report={'description':'Native Ubuntu HTTPS; first wave warmed; 6 measured waves of 175 reads plus one real preview/apply/rollback per wave; no GC forced; PSS/private dirty after idle',
            'measuredRequests':count,'mutationWorkflowMs':mutation_ms,'memory':samples,'p95Ms':{path:statistics.quantiles(values,n=20)[18] for path,values in latencies.items()}}
    print(json.dumps(report,indent=2),flush=True)
    pathlib.Path('/tmp/wf-perf-native.json').write_text(json.dumps(report,indent=2))
    for key,budget in [('api',65536),('agent',16384)]:
        values=[x[key]['privateDirtyKiB'] for x in samples[1:]]
        assert statistics.median(values[-3:])-statistics.median(values[:3]) <= budget,(key,values)
        assert values[-1]-min(values[:2])<=budget,(key,values)
    for path,p95 in report['p95Ms'].items():assert p95 < (2500 if path.endswith('/firewall') or path.endswith('/pending') else 750),(path,p95)
    assert max(mutation_ms)<30000,mutation_ms
    evidence('native process memory and HTTP latency guardrails')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('stage',choices=['apply','post-reboot','performance']);stage=ap.parse_args().stage
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and os.geteuid()==0 and socket.gethostname()=='wf-native' and system('systemd-detect-virt',check=False).returncode==0, 'Disposable CI Multipass guest only.'
    evidence('exact installed distro UFW dpkg identity '+expected_ufw_version())
    {'apply':setup_and_validate,'post-reboot':post_reboot,'performance':performance}[stage]()
