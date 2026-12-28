#!/usr/bin/env python3
"""Actual installed API/PAM/systemd/UFW against a fresh host-attested isolated lab."""
import importlib.util
import hashlib
import json
import os
import pathlib
import sys
import time
spec=importlib.util.spec_from_file_location('safe_apply',pathlib.Path(__file__).with_name('safe-apply-native.py'))
native=importlib.util.module_from_spec(spec);spec.loader.exec_module(native)
Client,system,wait_for,evidence,snapshot,JOURNAL,rule=(getattr(native,n) for n in ('Client','system','wait_for','evidence','snapshot','JOURNAL','rule'))
assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_LAB')=='1'
assert pathlib.Path('/.dockerenv').exists()
assert os.uname().nodename.startswith('wf-writable-')
assert pathlib.Path('/etc/wallforge/docker-writable-lab').read_text() == f'wallforge-docker-writable-v1 {os.uname().nodename}\n'
base=pathlib.Path('/var/lib/wallforge-agent/writable-acceptance-baseline')
bootfile=base.with_name('writable-acceptance-boot')
agent_spec=importlib.util.spec_from_file_location('agent','/usr/local/libexec/wallforge-agent.py')
agent=importlib.util.module_from_spec(agent_spec);agent_spec.loader.exec_module(agent)
assert os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino
boot=agent.docker_boot_id()
def status():return system('ufw','status').stdout.splitlines()[0]
def health():
    value=Client().call('/api/health')
    assert value['status']=='ok' and value['version']=='0.3.10' and value['channel']=='local-candidate',value
    return value
if sys.argv[1:]==['post-restart']:
    # Boot restores files before UFW; API health may precede the agent's final live
    # verification/clear by a few seconds. Keep the pre-UFW journal and exact bytes gates.
    wait_for(lambda:not JOURNAL.exists(),timeout=20)
    assert not JOURNAL.exists()
    assert bootfile.read_text()!=boot, 'Container restart must change boot identity'
    assert status()=='Status: active' and snapshot()==base.read_text().splitlines()
    assert system('systemctl','is-active','wallforge-recovery.timer').stdout.strip()=='active'
    assert 'boot-preimage-restored' in system('journalctl','-b','-u','wallforge-boot-recovery','--no-pager').stdout
    assert hashlib.sha256(native.DISABLED.read_bytes()).hexdigest()==base.with_name('writable-disabled-reboot.sha256').read_text()
    c=Client();c.login('wf-writable-postreboot','admin')
    row=next(r for r in c.call('/api/host/firewall/rules')['rules'] if r['rule'] and r['rule']['portStart']==18082)
    assert not row['enabled'] and row['position'] is None
    c.row_change('rule-discard',18082);assert not native.DISABLED.exists() and snapshot()==base.read_text().splitlines()
    evidence('actual container restart: pre-UFW restore, exact disabled state bytes, no reinsertion, explicit discard and exact baseline')
    sys.exit(0)
assert len(sys.argv)==1 and status()=='Status: inactive'
health()
admin=Client();viewer=Client()
admin.login('wf-writable-test-admin','admin');viewer.login('wf-writable-test-viewer','viewer')
assert admin.call('/api/auth/me')['mode']=='docker-writable-lab'
service='/api/host/services/'
def action(unit,op,status=200,ack=True,csrf=True):
    return admin.call(service+'action',dict(unit=unit,action=op,acknowledged=ack),status=status,csrf=csrf)
def inventory():return admin.call(service+'inventory')
def state(unit):return next(r for r in inventory()['units'] if r['unit']==unit)
def package(name):return next(r for r in inventory()['catalog'] if r['package']==name)
def changes(op, r=None, idx=None, confirm=True):
    cid=admin.preview(r,op,idx)['changeId']; assert admin.change('apply',cid)['pending']
    assert json.loads(JOURNAL.read_text())['boot']==boot, 'Hardened agent and container console must share boot identity'
    if confirm:assert not admin.change('confirm',cid)['pending']
    return cid
viewer.call(service+'inventory',status=403)
viewer.preview(rule(),status=403)
admin.call(native.PREFIX+'preview',dict(operation='enable',index=None,rule=None),status=400,csrf=False)
for unit,op in [('wallforge-api.service','stop'),('ssh.service','stop'),('ufw.service','stop'),('nginx.service;id','start'),('nginx','upgrade')]:action(unit,op,409)
action('nginx','install',409,ack=False)
assert state('wallforge-api.service')['active']=='active'
evidence('real container inventory, protected services, injection rejection, viewer and CSRF')
viewer.call(service+'packages?q=nginx',status=403)
result=admin.call(service+'packages?q=ufw&limit=5')
ufw=next(x for x in result['items'] if x['name']=='ufw')
assert result['readOnly'] is True and ufw['installationSupported'] is True,result
unsupported=admin.call(service+'packages?limit=5')
assert unsupported['readOnly'] is True and len(unsupported['items'])==5
assert any(x['name'] not in ('ufw','nginx','openssh-server') for x in unsupported['items'])
assert all(not x['installationSupported'] for x in unsupported['items'] if x['name'] not in ('ufw','nginx','openssh-server')),unsupported
evidence('actual writable-lab catalogue read-only listing, existing selected support and viewer denial')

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
for op,prop,target in [('stop','active','inactive'),('disable','boot','disabled'),('enable','boot','enabled'),('start','active','active'),('restart','active','active'),('stop','active','inactive'),('disable','boot','disabled')]:
    assert action('nginx.service',op)['accepted'] and state('nginx.service')[prop]==target
assert admin.call(service+'logs?unit=nginx.service')['entries']
evidence('signed selected APT installation, actual nginx lifecycle, boot policy and logs')
changes('enable'); assert status()=='Status: active'
before=snapshot();base.write_text('\n'.join(before)+'\n');bootfile.write_text(boot)
for port in (22,5443,5444):admin.preview(rule(port),status=409)
admin.preview(None,'delete',1,status=409)
table=admin.call('/api/host/firewall/rules')
assert len(table['rules'])==len(admin.rules()) and table['toggleSupported']
assert any(r['protected'] and r['rule'] and r['rule']['portStart']==5443 for r in table['rules'])
viewer.call('/api/host/firewall/rules',status=403)
def kernel_rule(port,family,expected):
    r=rule(port,family)
    result=system('iptables' if family==4 else 'ip6tables','-C','ufw-user-input' if family==4 else 'ufw6-user-input','-p','tcp',
                  '-s',r['source'],'-d',r['destination'],'--dport',str(port),'-j','ACCEPT',check=False)
    assert result.returncode==(0 if expected else 1),(result.returncode,result.stderr)
caps=admin.call('/api/host/firewall/rules')['ruleCapabilities']
assert caps['expandedAvailable'] and caps['observedUfwVersion']=='0.36.2-6'
for r in (dict(rule(),protocol='any',portEnd=18082),
          dict(rule(),protocol='any',portStart=None,portEnd=None),
          dict(rule(family=6),protocol='ipv6',portStart=None,portEnd=None)):
    admin.preview(r,status=409)
for family in (4,6):
    for protocol in ('any','gre'):
        r=dict(rule(family=family),protocol=protocol)
        if protocol=='gre':r.update(portStart=None,portEnd=None)
        cid=changes('create',r,confirm=False)
        inv=admin.call('/api/host/firewall/rules')
        selected=next(x for x in inv['rules'] if x['rule']==r);assert selected['manageable'] and not selected['protected']
        actual=('tcp','udp') if protocol=='any' else ('gre',)
        for proto in actual:
            args=['iptables' if family==4 else 'ip6tables','-C','ufw-user-input' if family==4 else 'ufw6-user-input',
                  '-p',proto,'-s',r['source'],'-d',r['destination']]
            if r['portStart'] is not None:args+=['--dport',str(r['portStart'])]
            args+=['-j','ACCEPT']
            assert system(*args,check=False).returncode==0
        admin.change('rollback',cid);assert snapshot()==before
evidence('actual isolated Docker versioned protocol capability, any single TCP+UDP and GRE kernel shapes, unsafe broad rejected and exact rollback')
# Typed source/destination kernel verification and dual desired-state exactness;
# separate host-controlled Windows disposable Docker acceptance is required.
assert caps['portSelectors']['available']
for family in (4,6):
    for proto in ('tcp','udp'):
        r=dict(rule(family=family),protocol=proto,portStart=None,portEnd=None,
               sourcePorts=[[23000,23009],[23015,23015]],destinationPorts=[[18080,18080],[18082,18082]])
        for bad in (dict(r,protocol='any'),dict(r,destinationPorts=[]),dict(r,destinationPorts=[[22,22],[18080,18080]])):
            admin.preview(bad,status=409)
        def typed_kernel(expected):
            args=['iptables' if family==4 else 'ip6tables','-C','ufw-user-input' if family==4 else 'ufw6-user-input',
                  '-p',proto,'-m','multiport','--dports','18080,18082','-m','multiport','--sports','23000:23009,23015',
                  '-s',r['source'],'-d',r['destination'],'-j','ACCEPT']
            result=system(*args,check=False);assert result.returncode==(0 if expected else 1),(args,result.returncode,result.stderr)
        def typed_row(op,commit=True):
            inv=admin.call('/api/host/firewall/rules');row=next(x for x in inv['rules'] if x['rule']==r)
            preview=admin.call('/api/host/firewall/changes/preview',dict(operation=op,index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
            cid=preview['changeId'];admin.change('apply',cid)
            if commit:admin.change('confirm',cid)
            return cid
        changes('create',r);typed_kernel(True)
        typed_row('rule-disable');typed_kernel(False)
        saved=native.DISABLED.read_bytes();assert snapshot()==before
        cid=typed_row('rule-enable',False);typed_kernel(True)
        admin.change('rollback',cid);typed_kernel(False);assert snapshot()==before and native.DISABLED.read_bytes()==saved
        typed_row('rule-discard');assert snapshot()==before and not native.DISABLED.exists()
evidence('actual isolated Docker typed IPv4/IPv6 source/destination selector kernel matches, protected/any/source-only refused, exact dual lifecycle rollback')
# P2A host direction/explicit interface; kernel scope only here. Native
# guest supplies independent packet topology. Dedicated lab interface only.
scopes=caps['directionSelectors']
assert scopes['available'] and scopes['interfaceAvailable']
assert 'eth0' in {x['name'] for x in scopes['interfaces']}
for family in (4,6):
    for proto in ('tcp','udp'):
        incoming=dict(rule(family=family),protocol=proto,direction='in',interface='eth0')
        outgoing=dict(incoming,action='deny',source=incoming['destination'],destination=incoming['source'],
                      direction='out',portStart=None,portEnd=None,sourcePorts=[[25000,25009]],destinationPorts=[[18140,18140]])
        for bad in (dict(incoming,interface='eth0+'),dict(incoming,direction='route'),
                    dict(outgoing,sourcePorts=[]),dict(outgoing,sourcePorts=[[22,22]]),dict(outgoing,destinationPorts=[[5443,5443]])):
            admin.preview(bad,status=409)
        for r in (incoming,outgoing):
            def scoped_kernel(expected):
                direction=r['direction'];args=['iptables' if family==4 else 'ip6tables','-C',
                    ('ufw' if family==4 else 'ufw6')+'-user-'+('input' if direction=='in' else 'output'),
                    '-i' if direction=='in' else '-o','eth0','-p',proto,'-s',r['source'],'-d',r['destination']]
                if direction=='in':args+=['--dport','18080','-j','ACCEPT']
                else:args+=['-m','multiport','--dports','18140','-m','multiport','--sports','25000:25009','-j','DROP']
                result=system(*args,check=False);assert result.returncode==(0 if expected else 1),(args,result.returncode,result.stderr)
            def scoped_row(op,commit=True):
                inv=admin.call('/api/host/firewall/rules');row=next(x for x in inv['rules'] if x['rule']==r)
                preview=admin.call(native.PREFIX+'preview',dict(operation=op,index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
                assert preview['interfaceBindings']['eth0']>0
                cid=preview['changeId'];admin.change('apply',cid)
                if commit:admin.change('confirm',cid)
                return cid
            changes('create',r);scoped_kernel(True)
            scoped_row('rule-disable');scoped_kernel(False)
            saved=native.DISABLED.read_bytes();assert snapshot()==before
            cid=scoped_row('rule-enable',False);scoped_kernel(True)
            admin.change('rollback',cid);scoped_kernel(False);assert snapshot()==before and native.DISABLED.read_bytes()==saved
            scoped_row('rule-discard');assert snapshot()==before and not native.DISABLED.exists()
evidence('actual isolated Docker host INPUT/OUTPUT interface kernel scope and exact desired dual lifecycle, protected both ports and unsupported route refused')
# P2B actual lab capability is observational only here; this one-link
# disposable launcher does not add interfaces or enable forwarding.
route_cap=caps['routeSelectors']
assert route_cap['forwardingReadOnly'] and route_cap['requiresDistinctInterfaces'] and route_cap['requiresBothPorts']
assert route_cap['available']==scopes['routeAvailable']
for f in (4,6):
    data=dict(rule(family=f),portStart=None,portEnd=None,sourcePorts=[[30000,30009]],
              destinationPorts=[[18200,18200]],direction='route',interface=None,inputInterface='eth0',outputInterface='eth0')
    admin.preview(data,status=409)
    admin.preview(dict(data,outputInterface='wf-absent'),status=409)
assert snapshot()==before and not native.DISABLED.exists()
evidence('actual isolated Docker routed capability read-only, same/absent interface pair rejected; no forwarding or topology change')
for family in (4,6):
    kernel_rule(18080,family,False)
    changes('create',rule(family=family));kernel_rule(18080,family,True)
    table=admin.call('/api/host/firewall/rules');row=next(r for r in table['rules'] if r['rule'] and r['rule']['portStart']==18080)
    assert row['rule']==rule(family=family) and row['manageable'] and not row['protected'];idx=row['position']
    changes('update',rule(18081,family),idx);kernel_rule(18080,family,False);kernel_rule(18081,family,True)
    idx=next(i for i,line in enumerate(admin.rules(),1) if '18081/tcp' in line)
    changes('delete',idx=idx);kernel_rule(18081,family,False)
    assert snapshot()==before
    evidence(f'actual IPv{family} UFW create/update/delete, live kernel rules and exact rule-file baseline')
for family in (4,6):
    changes('create',rule(family=family))
    admin.row_change('rule-disable',18080,family);kernel_rule(18080,family,False)
saved=native.DISABLED.read_bytes()
cid=admin.row_change('rule-enable',18080,6,confirm=False);kernel_rule(18080,6,True)
admin.change('rollback',cid);kernel_rule(18080,6,False);assert native.DISABLED.read_bytes()==saved
for family in (6,4):
    admin.row_change('rule-enable',18080,family);kernel_rule(18080,family,True)
    row=next(r for r in admin.call('/api/host/firewall/rules')['rules'] if r['rule'] and r['rule']['portStart']==18080 and r['rule']['family']==family)
    changes('delete',idx=row['position']);kernel_rule(18080,family,False)
assert snapshot()==before and not native.DISABLED.exists()
evidence('actual independent IPv4/IPv6 Docker rule lifecycle, persistent disabled state and exact dual rollback')
cid=changes('disable',confirm=False);assert status()=='Status: inactive'
admin.change('rollback',cid);assert status()=='Status: active' and snapshot()==before
changes('disable');assert status()=='Status: inactive'
changes('enable');assert status()=='Status: active'
cid=changes('disable',confirm=False)
try:
    system('systemctl','stop','wallforge-agent.service','wallforge-api.service')
    wait_for(lambda:not JOURNAL.exists() and status()=='Status: active',timeout=125)
    assert snapshot()==before
finally:
    system('systemctl','start','wallforge-agent.service','wallforge-api.service')
# Wait for API via actual TLS connection after intentionally stopping it.
end=time.monotonic()+60
while True:
    try: health();break
    except OSError:
        if time.monotonic()>=end:raise
        time.sleep(1)
assert boot==agent.docker_boot_id(), 'Agent restart must retain container boot identity'
evidence('independent timed UFW recovery with API and agent stopped; shared boot identity verified')
admin.call('/api/auth/me',status=401);evidence('API restart invalidates prior Docker lab session')
admin=Client();admin.login('wf-writable-reboot-admin','admin')
changes('create',rule(18082))
admin.row_change('rule-disable',18082);assert snapshot()==before
base.with_name('writable-disabled-reboot.sha256').write_text(hashlib.sha256(native.DISABLED.read_bytes()).hexdigest())
admin.row_change('rule-enable',18082,confirm=False);assert not native.DISABLED.exists() and JOURNAL.exists()
evidence('unconfirmed re-enable with exact dual preimage ready for host-controlled Docker restart')
