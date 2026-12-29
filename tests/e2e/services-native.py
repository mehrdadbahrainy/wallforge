#!/usr/bin/env python3
"""Native disposable Ubuntu only. Exercise actual authenticated service endpoints."""
import os, pathlib, sys, time, subprocess, json, statistics, hashlib, secrets
import importlib.util
spec=importlib.util.spec_from_file_location("safe_apply_native",pathlib.Path(__file__).with_name("safe-apply-native.py"))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
Client,system,wait_for,evidence,snapshot,JOURNAL=(getattr(module,n) for n in ("Client","system","wait_for","evidence","snapshot","JOURNAL"))
import socket
assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native' and system('systemd-detect-virt',check=False).returncode==0 and pathlib.Path('/run/systemd/system').is_dir()
evidence('exact installed distro UFW dpkg identity '+module.expected_ufw_version())
admin=Client();viewer=Client()
admin_password=admin.login('wf-service-admin','admin');viewer.login('wf-service-viewer','viewer')
service='/api/host/services/'
def action(unit,op,status=200,ack=True,csrf=True):
    return admin.call(service+'action',dict(unit=unit,action=op,acknowledged=ack),status=status,csrf=csrf)
def inventory():return admin.call(service+'inventory')
def state(unit):return next(r for r in inventory()['units'] if r['unit']==unit)
def package(name):return next(r for r in inventory()['catalog'] if r['package']==name)
def status():return system('ufw','status').stdout.splitlines()[0]
viewer.call(service+'inventory',status=403)
viewer.call(service+'logs?unit=ufw.service',status=403)
viewer.call(service+'action',dict(unit='nginx',action='install',acknowledged=True),status=403)
assert any(r['unit']=='wallforge-api.service' for r in inventory()['units'])
assert package('ufw')['installed']!='(none)'
assert package('openssh-server')['candidate']!='(none)'
assert state('wallforge-api.service')['active']=='active'
for unit,op in [('wallforge-api.service','stop'),('ssh.service','stop'),('ssh.service','disable'),('ufw.service','stop'),('nginx.service;id','start'),('openssh-server;id','install'),('nginx','upgrade')]:action(unit,op,409)
action('nginx','install',409,ack=False);action('nginx','install',400,csrf=False)
admin.call(service+'logs?unit=wallforge-agent.service',status=409)
evidence('service inventory, package candidates, role/CSRF, protected services and injection rejection')
assert package('nginx')['metadataState']=='ready' and package('nginx')['candidate']!='(none)'
if package('nginx')['installed']=='(none)':
    assert action('nginx','install')['accepted']
    def install_finished():
        row=package('nginx')
        if row.get('metadataState')=='retryable':
            assert row['installed']==row['candidate']=='unknown',row
            evidence('transient APT metadata race explicitly reported; continue bounded install verification')
            return False
        assert row.get('metadataState')=='ready',row
        return row['installed']!='(none)' and not any(state in row['job'] for state in ('active','activating','deactivating','reloading'))
    wait_for(install_finished,timeout=300)
    assert 'success' in package('nginx')['job'],package('nginx')
assert system('dpkg-query','-W','-f=${Status}','nginx').stdout=='install ok installed'
assert action('nginx.service','stop')['accepted'];assert state('nginx.service')['active']=='inactive'
assert action('nginx.service','disable')['accepted'];assert state('nginx.service')['boot']=='disabled'
assert action('nginx.service','enable')['accepted'];assert state('nginx.service')['boot']=='enabled'
assert action('nginx.service','start')['accepted'];assert state('nginx.service')['active']=='active'
assert action('nginx.service','restart')['accepted'];assert state('nginx.service')['active']=='active'
logs=admin.call(service+'logs?unit=nginx.service')['entries'];assert 0<len(logs)<=50 and all(len(x['message'])<=1000 for x in logs)
assert action('nginx.service','stop')['accepted'];assert action('nginx.service','disable')['accepted']
evidence('actual selected APT installation, service start/stop/restart, boot enable/disable, bounded journal')
# Preserve native rules and config before firewall-wide state transition; rollback on explicit cancellation.
pre=snapshot();conf=pathlib.Path('/etc/ufw/ufw.conf').read_bytes();assert status()=='Status: active'
prefix='/api/host/firewall/changes/'
p=admin.call(prefix+'preview',dict(operation='disable',index=None,rule=None));c=p['changeId']
assert admin.call(prefix+'apply',dict(changeId=c))['pending'];assert status()=='Status: inactive'
action('nginx.service','start',409)
assert not admin.call(prefix+'rollback',dict(changeId=c))['pending'];assert status()=='Status: active';assert snapshot()==pre and pathlib.Path('/etc/ufw/ufw.conf').read_bytes()==conf
# Confirm a disabled state then enable through independent pending rollback; restore final baseline.
p=admin.call(prefix+'preview',dict(operation='disable',index=None,rule=None));admin.call(prefix+'apply',dict(changeId=p['changeId']));admin.call(prefix+'confirm',dict(changeId=p['changeId']));assert status()=='Status: inactive'
# D1 observes the already-existing confirmed inactive interval. No additional
# policy writes, restart, or change to the original enable/rollback gate.
assert not JOURNAL.exists()
conf_disabled=pathlib.Path('/etc/ufw/ufw.conf').read_bytes();inactive_files=snapshot();inactive_state=module.status_details_native_state()
status_details=admin.call('/api/host/firewall/status-details')
assert status_details['observedUfwVersion']==module.expected_ufw_version()
assert status_details['configurationStatus']=='known' and status_details['configuration']['enabled'] is False
assert status_details['observedManagedStatus']=='inactive' and status_details['agreement']=='matches' and status_details['effectivePolicy']=='not-inspected' and status_details['issues']==[]
assert snapshot()==inactive_files and pathlib.Path('/etc/ufw/ufw.conf').read_bytes()==conf_disabled and module.status_details_native_state()==inactive_state and not JOURNAL.exists()
evidence('actual D1 read-only configured disabled and reported inactive agree; existing inactive preimage unchanged')
# Source-scoped private relay only, without adding/deleting an inactive UFW rule.
module.status_details_browser_gate('inactive',admin)
p=admin.call(prefix+'preview',dict(operation='enable',index=None,rule=None));admin.call(prefix+'apply',dict(changeId=p['changeId']));assert status()=='Status: active';admin.call(prefix+'confirm',dict(changeId=p['changeId']));assert snapshot()==pre
assert not JOURNAL.exists()
evidence('UFW enable/disable via durable preview, apply, confirm and exact rollback')
# Firewall-wide toggle uses the same INDEPENDENT host timer even when API and agent stop.
p=admin.call(prefix+'preview',dict(operation='disable',index=None,rule=None));admin.call(prefix+'apply',dict(changeId=p['changeId']));assert status()=='Status: inactive'
try:
    system('systemctl','stop','wallforge-api.service','wallforge-agent.service')
    wait_for(lambda: not JOURNAL.exists() and status()=='Status: active',timeout=125)
    assert snapshot()==pre
finally:
    system('systemctl','start','wallforge-agent.service','wallforge-api.service')
wait_for(lambda: system('curl','--cacert','/opt/wallforge/tls/localhost.crt','--fail','--silent','https://127.0.0.1:5443/api/health',check=False).returncode==0)
evidence('independent host timer restores UFW engine with API and agent stopped')
admin.call('/api/auth/me',status=401);viewer.call('/api/auth/me',status=401);admin.login('wf-service-admin','admin',admin_password)
evidence('native restart invalidates both prior admin and viewer cookies')
# Repeated inventory/log reads after package warmup; no unbounded growth or repeated background timers.
def dirty(unit):
    pid=system('systemctl','show',unit,'--property=MainPID','--value').stdout.strip();assert int(pid)>0
    return sum(int(line.split()[1]) for line in pathlib.Path('/proc',pid,'smaps_rollup').read_text().splitlines() if line.startswith(('Private_Dirty:','Private_Clean:')))
for _ in range(5): inventory();admin.call(service+'logs?unit=nginx.service')
before=[dirty(u) for u in ('wallforge-api','wallforge-agent')];latencies=[]
for i in range(30):
    start=time.monotonic();inventory();admin.call(service+'logs?unit=nginx.service');latencies.append((time.monotonic()-start)*1000)
after=[dirty(u) for u in ('wallforge-api','wallforge-agent')];p95=sorted(latencies)[int(len(latencies)*.95)-1]
print(json.dumps(dict(samples=30,combinedP95Ms=p95,beforeKiB=before,afterKiB=after)))
assert p95<8000 and all(a-b<16384 for a,b in zip(after,before))
evidence('service inventory/journal repeated native latency and process-memory guardrails')
