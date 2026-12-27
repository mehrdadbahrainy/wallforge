#!/usr/bin/env python3
"""Installed API/agent worker acceptance on disposable VM or host-attested isolated Docker only."""
import importlib.util
import fcntl
import select
import os
import pathlib
import subprocess
import time

ROOT=pathlib.Path(__file__).parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj);return obj
native=load('native',ROOT/'safe-apply-native.py')
fixture=load('fixture',ROOT/'apt-transaction-engine.py')
Client,system,evidence,wait_for,JOURNAL,rule=(getattr(native,n) for n in ('Client','system','evidence','wait_for','JOURNAL','rule'))
assert os.geteuid()==0
docker=pathlib.Path('/.dockerenv').exists()
host=os.uname().nodename
if docker:
    assert os.environ.get('WALLFORGE_DISPOSABLE_LAB')=='1' and host.startswith('wf-writable-')
    assert pathlib.Path('/etc/wallforge/docker-writable-lab').read_text()==f'wallforge-docker-writable-v1 {host}\n'
else:
    assert os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and host=='wf-native'
assert not JOURNAL.exists()
api='/api/host/packages/'
admin=Client();viewer=Client();second=Client()
admin.login('wf-pkg-test-admin','admin');viewer.login('wf-pkg-test-viewer','viewer');second.login('wf-pkg-test-second','admin')

def plan(op,names,selection='selected',client=admin,status=200,csrf=True):
    return client.call(api+'plan',dict(operation=op,selection=selection,packages=names),status=status,csrf=csrf)

def confirm(p,client=admin,status=200,csrf=True):
    return client.call(api+'confirm',dict(planId=p['planId']),status=status,csrf=csrf)

def job_status(j=None,client=admin,status=200):
    return client.call(api+'job'+('?jobId='+j if j else ''),status=status)

def finish(j,expected='succeeded'):
    def done():
        value=job_status(j)
        return value['state'] in ('succeeded','failed','interrupted')
    wait_for(done,timeout=300)
    value=job_status(j);assert value['state']==expected,value
    latest=job_status();assert latest['jobId']==j and latest['state']==expected
    if expected=='succeeded':
        assert value['changes'] and all(x['verification']=='matched' and x['observedVersion']==x['candidateVersion'] for x in value['changes']),value
    else:assert value['error']
    return value

def execute(p,expected='succeeded'):
    assert p['canConfirm'],p
    job=confirm(p);assert job['state'] in ('queued','running')
    return finish(job['jobId'],expected)

Client().call(api+'upgradable',status=401)
viewer.call(api+'upgradable',status=403)
viewer.call(api+'job',status=403)
plan('install',['redis-server'],client=viewer,status=403)
plan('install',['redis-server'],csrf=False,status=400)
admin.call(api+'confirm',dict(planId='a'*48),status=400,csrf=False)
admin.call(api+'job?jobId=invalid',status=400)
plan('install',['-y'],status=409)
plan('install',['http://invalid.example/package.deb'],status=409)
plan('upgrade',['foo'],selection='all',status=409)
evidence('actual package API admin/viewer/CSRF/injection protections')

# Preserve only the prior fixed named selected initial-install route. Installed protected
# targets are rejected without dispatch; no generalized transaction exception is created.
admin.call('/api/host/services/action',dict(unit='ufw',action='install',acknowledged=True),status=409)
if fixture.installed('openssh-server') is None:
    result=admin.call('/api/host/services/action',dict(unit='openssh-server',action='install',acknowledged=True))
    assert result['accepted']
    def legacy_done():
        props=dict(line.split('=',1) for line in system('systemctl','show','wallforge-install@openssh-server.service',
            '--property=ActiveState,Result,ExecMainStartTimestampMonotonic').stdout.splitlines() if '=' in line)
        if props.get('ExecMainStartTimestampMonotonic','0') in ('','0') or props.get('ActiveState') in ('active','activating','deactivating','reloading'):return None
        return props
    wait_for(lambda:legacy_done() is not None,timeout=300)
    row=next(x for x in admin.call('/api/host/services/inventory')['catalog'] if x['package']=='openssh-server')
    if 'success' in row['job']:
        assert fixture.installed('openssh-server') is not None
        evidence('actual fixed signed initial OpenSSH API route completed; no generalized protected update')
    else:
        assert fixture.installed('openssh-server') is None
        evidence('actual fixed initial OpenSSH safely refused because fresh-only signed dependency graph unavailable')
else:
    admin.call('/api/host/services/action',dict(unit='openssh-server',action='install',acknowledged=True),status=409)
    evidence('actual installed protected OpenSSH initial-install endpoint denied')
assert not plan('install',['openssh-server'])['canConfirm']


# Official selected Redis install if the configured signed repository and safety graph permit.
# Fixture repository below is the mandatory deterministic install gate, not a bypass for blocked Redis.
redis=plan('install',['redis-server'])
if redis['canConfirm']:
    execute(redis)
    assert fixture.installed('redis-server') is not None
    evidence('actual additional signed Ubuntu Redis package installed through reviewed plan')
    # Existing WallForge service lifecycle allowlist does not include Redis; fixture cleanup via
    # local disposable-root console only, not a claimed arbitrary service control.
    system('systemctl','stop','redis-server.service',check=False)
    system('systemctl','disable','redis-server.service',check=False)
else:
    print('INFO optional Redis install safely blocked:',redis['blocked'],flush=True)

repo=fixture.Repo()
try:
    repo.initial()
    p=plan('install',['wf-fixture-app','wf-fixture-all'])
    assert p['canConfirm'] and any(c['name']=='wf-fixture-dep' and not c['requested'] for c in p['changes']),p
    assert all('WallForgeFixture' in c['origin'] for c in p['changes'])
    confirm(p,second,status=409) # plans belong to requesting admin
    # Existing package lock blocks dispatch, does not consume authorized preview.
    with open('/var/lib/wallforge-agent/package.lock','a+b') as handle:
        fcntl.flock(handle,fcntl.LOCK_EX);confirm(p,status=409)
        fcntl.flock(handle,fcntl.LOCK_UN)
    # Existing firewall pending state also prevents package confirmation without consuming plan.
    if system('ufw','status').stdout.startswith('Status: active'):
        fw=admin.preview(rule(18095));admin.change('apply',fw['changeId'])
        try:confirm(p,status=409)
        finally:admin.change('rollback',fw['changeId'])
    execute(p)
    assert fixture.installed('wf-fixture-app')=='1.0' and fixture.installed('wf-fixture-dep')=='1.0' and fixture.installed('wf-fixture-all')=='1.0'
    evidence('actual signed fixture install + dependency, actor binding, legacy package lock and firewall pending guard')
    # A real independent APT frontend/system lock must prevent dpkg mutation while held.
    lockplan=plan('install',['wf-fixture-lock']);assert lockplan['canConfirm']
    locker=subprocess.Popen(['/usr/bin/python3','-c',
        'import apt_pkg,time\napt_pkg.init()\nwith apt_pkg.SystemLock():\n print("LOCKED",flush=True)\n time.sleep(120)'],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        assert select.select([locker.stdout],[],[],10)[0] and locker.stdout.readline().strip()=='LOCKED'
        lockjob=confirm(lockplan)['jobId']
        end=time.monotonic()+15
        while time.monotonic()<end:
            value=job_status(lockjob)
            assert fixture.installed('wf-fixture-lock') is None, 'dpkg mutated while an external APT frontend lock was held'
            if value['state'] in ('succeeded','failed','interrupted'):break
            time.sleep(1)
        assert value['state']!='succeeded',value
    finally:
        locker.terminate();locker.wait(timeout=10)
    # APT may refuse immediately, or wait and then validly execute only after acquiring
    # the actual lock and rechecking the live plan/expiry. Neither can race the lock.
    wait_for(lambda:job_status(lockjob)['state'] in ('succeeded','failed','interrupted'),timeout=120)
    value=job_status(lockjob)
    if value['state']=='succeeded':
        assert fixture.installed('wf-fixture-lock')=='1.0' and all(x['verification']=='matched' for x in value['changes'])
        system('dpkg','--remove','wf-fixture-lock') # test fixture cleanup, not product removal
    else:assert fixture.installed('wf-fixture-lock') is None
    evidence('actual independent APT frontend lock prevents concurrent package mutation; revalidation required after acquisition')
    stale=plan('install',['wf-fixture-stale']);assert stale['canConfirm']
    repo.updates()
    stalejob=execute(stale,'failed')
    assert fixture.installed('wf-fixture-stale') is None,stalejob
    evidence('actual metadata drift prevented stale confirmed plan from mutating packages')
    listing=admin.call(api+'upgradable?q=wf-fixture&limit=2&offset=0')
    assert listing['total']>=3 and len(listing['items'])==2 and listing['nextOffset']==2,listing
    assert not plan('upgrade',['wf-fixture-held'])['canConfirm']
    assert not plan('upgrade',['wallforge-fixture-protected'])['canConfirm']
    p=plan('upgrade',['wf-fixture-app']);execute(p)
    assert fixture.installed('wf-fixture-app')=='2.0' and fixture.installed('wf-fixture-dep')=='2.0'
    assert not plan('install',['wf-fixture-conflict'])['canConfirm']
    allp=plan('upgrade',[],'all')
    assert allp['canConfirm'] and allp['requested']==['wf-fixture-all'],allp
    assert {'wf-fixture-held','wallforge-fixture-protected'}<={x['name'] for x in allp['blocked']}
    execute(allp)
    assert fixture.installed('wf-fixture-all')=='2.0' and fixture.installed('wf-fixture-held')=='1.0' and fixture.installed('wallforge-fixture-protected')=='1.0'
    evidence('actual selected and all eligible updates; protected/held/conflict excluded, paginated list')
    fail=execute(plan('install',['wf-fixture-fail']),'failed')
    assert fail['changes'][0]['verification']=='unverified' and fixture.installed('wf-fixture-fail') is None
    assert system('dpkg','--audit').stdout.strip()
    plan('install',['wf-fixture-interrupt'],status=409)
    system('dpkg','--remove','wf-fixture-fail')
    assert not system('dpkg','--audit').stdout.strip()
    evidence('actual maintainer-script failure reported partial/unverified, broken dpkg blocks next preview; no automatic rollback')
    interrupt=confirm(plan('install',['wf-fixture-interrupt']))
    jid=interrupt['jobId']
    wait_for(lambda:repo.sentinel.exists(),timeout=90)
    assert job_status(jid)['state']=='running'
    second.call(api+'job?jobId='+jid,status=409)
    # While the worker is in an actual maintainer script, package/firewall/service mutations
    # remain blocked. Stopping only the known test worker simulates interruption.
    admin.preview(rule(18096),status=409)
    system('systemctl','stop',f'wallforge-package@{jid}.service')
    value=finish(jid,'interrupted');assert 'interrupted' in value['error'].lower()
    assert not JOURNAL.exists()
    evidence('actual interrupted package job reconciled without retry or fabricated rollback; firewall protected')
finally:
    repo.cleanup()
