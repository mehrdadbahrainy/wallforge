"""Exact reviewed A2 producer and its isolated simulated backend; no real UFW,
NSS, files, packets or commands, not installed/native qualification."""
import copy,hashlib,json,pathlib,subprocess,sys,types
from unittest import mock
REF='18fb5d277f56d6133f76946a9ab9fad1eac38f8a'
integrated='--integrated' in sys.argv
COMPOSED='ab1f340de8371474ded41ba4172143b89a930643'
def read_source(path):
    if integrated:return pathlib.Path(path).read_bytes()
    return subprocess.check_output(['git','show',REF+':'+path])
if integrated:
    assert subprocess.check_output(['git','hash-object','ops/agent/wallforge-agent.py'],text=True).strip()==COMPOSED
    assert subprocess.check_output(['git','hash-object','tests/agent/test_safe_apply.py'],text=True).strip()=='c70f5af49873e047d04e04a26f52ad65f4d33cb8'
    assert subprocess.check_output(['git','hash-object','tests/agent/test_ufw_profile_rule.py'],text=True).strip()=='8cbd963e0c3a0e6ece54f495c14c3a72abd6f407'
source=read_source('ops/agent/wallforge-agent.py')
a=types.ModuleType('fixture_a2_agent');a.__file__='wallforge-agent.py'
exec(compile(source,'wallforge-agent.py','exec'),a.__dict__)
tests=read_source('tests/agent/test_safe_apply.py').decode()
tests=tests.replace("spec=importlib.util.spec_from_file_location('agent',pathlib.Path(__file__).parents[2]/'ops/agent/wallforge-agent.py')\na=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)","")
m=types.ModuleType('test_safe_apply');m.a=a;m.__file__='test_safe_apply.py';sys.modules[m.__name__]=m
exec(compile(tests,'test_safe_apply.py','exec'),m.__dict__)
p=types.ModuleType('fixture_a2_tests');p.__file__='test_ufw_profile_rule.py'
exec(compile(read_source('tests/agent/test_ufw_profile_rule.py'),'test_ufw_profile_rule.py','exec'),p.__dict__)
def profile(name,ports):
    return f'[{name}]\ntitle=Fixture\ndescription=Safe synthetic installed definition\nports={ports}\n'.encode()
files={'tcp':profile('WF A2 Probe TCP','18080/tcp'),'udp':profile('WF A2 Probe UDP','18081/udp'),
       'range':profile('WF Range','18082:18083/tcp'),'group':profile('WF Group','18084/tcp|18085/udp'),
       'implicit':profile('WF Implicit','18086'),'protected':profile('WF Protected','22/tcp'),
       'dup1':profile('WF Duplicate','18087/tcp'),'dup2':profile('WF Duplicate','18088/tcp'),
       'named':profile('WF Named','http/tcp')}
def catalogue(fs=files,protected={22,2222,5443}):
    backend=mock.Mock();backend.rule_version.return_value=a.QUALIFIED_UFW_VERSION;backend.protected_ports.return_value=protected
    with mock.patch.object(a,'profile_directory_snapshot',return_value=(fs,[])),mock.patch.object(a,'observe_profile_services',return_value=((frozenset({'http','www'}),'a'*64),None)),mock.patch.object(a.socket,'getservbyname',side_effect=AssertionError('NSS forbidden')):
        return a.profile_catalogue(backend)
cat=catalogue();ctx=a.profile_rule_bindings(cat)
assert sorted(ctx['profiles'])==['WF A2 Probe TCP','WF A2 Probe UDP']
case=p.ProfileManagerTests();case.setUp();case.backend.ctx=ctx
def mk(name,family=4,action='allow'):
    return dict(family=family,action=action,source='198.18.0.2/32' if family==4 else '2001:db8:31::2/128',
                destination='198.18.0.1/32' if family==4 else '2001:db8:31::1/128',**ctx['profiles'][name])
tcp=mk('WF A2 Probe TCP');udp=mk('WF A2 Probe UDP',action='deny');v6=mk('WF A2 Probe UDP',6)
def operation(op,rule=None,selected=None,resolve='rollback'):
    inv=case.send('firewall-rules');row=next((x for x in inv['rules'] if x['rule']==selected),None) if selected else None
    body=dict(operation=op,index=row['position'] if row else None,rule=rule)
    if row:body.update(snapshot=inv['snapshot'],identity=row['identity'])
    preview=case.send('preview',change=body);pending=case.send('apply',changeId=preview['changeId'])
    assert pending['pending'] and pending['changeId']==preview['changeId']
    case.send(resolve,changeId=preview['changeId'])
    return dict(before=inv,body=body,preview=preview,pending=pending,after=case.send('firewall-rules'))
try:
    counter=iter(range(1,100))
    with mock.patch.object(a.secrets,'token_hex',lambda n: format(next(counter),f'0{n*2}x')):
        initial=case.send('firewall-rules')
        case.backend.ctx=None;unqualified=case.send('firewall-rules');case.backend.ctx=ctx
        create=operation('create',tcp,resolve='confirm');edit=operation('update',udp,tcp)
        disable=operation('rule-disable',selected=tcp,resolve='confirm');enable=operation('rule-enable',selected=tcp)
        discard=operation('rule-discard',selected=tcp);restore=operation('rule-enable',selected=tcp,resolve='confirm')
        delete=operation('delete',selected=tcp);create6=operation('create',v6)
        case.backend.live_valid=False;drift=case.send('firewall-rules');case.backend.live_valid=True
        changed=catalogue({**files,'tcp':profile('WF A2 Probe TCP','18090/tcp')})
        # Exact producer projection of an unsupported multi-component app;
        # never fabricate a normalized typed rule from numbered text.
        group_lines=['### tuple ### allow tcp 18084 198.18.0.1 any 198.18.0.2 WF%20Group - in',
                     "-A ufw-user-input -p tcp -d 198.18.0.1 --dport 18084 -s 198.18.0.2 -j ACCEPT -m comment --comment 'dapp_WF%20Group'",
                     '### tuple ### allow udp 18085 198.18.0.1 any 198.18.0.2 WF%20Group - in',
                     "-A ufw-user-input -p udp -d 198.18.0.1 --dport 18085 -s 198.18.0.2 -j ACCEPT -m comment --comment 'dapp_WF%20Group'"]
        group=p.snapshot(group_lines);numbered=['[ 1] 198.18.0.1 WF Group ALLOW IN    198.18.0.2']
        opaque=a.structured_rows(group,numbered,{22,2222,5443},a.tuple_rows(group,numbered,ctx['profiles']))
        assert opaque['rules'][0]['rule'] is None and not opaque['rules'][0]['manageable']
        opaque['ruleCapabilities']=drift['ruleCapabilities']
        out=dict(backend=COMPOSED if integrated else REF,sourceSha256=hashlib.sha256(source).hexdigest(),catalogue=cat,changed=changed,context=ctx,initial=initial,unqualified=unqualified,drift=drift,opaque=opaque,tcp=tcp,udp=udp,v6=v6,create=create,edit=edit,disable=disable,enable=enable,discard=discard,restore=restore,delete=delete,create6=create6)
        if integrated:
            # Actual composed producer discovery and inactive desired opposite
            # mode; no capabilities/rows/identity synthesized by browser.
            annotation=dict(m.rule(18089),logMode='log',comment='A2 fixture')
            routed=dict(family=4,action='allow',protocol='tcp',source='198.18.40.2/32',destination='198.18.41.2/32',portStart=None,portEnd=None,sourcePorts=[[30000,30000]],destinationPorts=[[18102,18102]],direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
            active_profile=case.send('firewall-rules')
            operation('rule-disable',selected=tcp,resolve='confirm')
            opposite=operation('create',annotation,resolve='confirm')['after']
            assert not opposite['ruleCapabilities']['applicationProfileSelectors']['available']
            assert any(r['rule']==tcp and not r['enabled'] and not r['manageable'] for r in opposite['rules'])
            operation('delete',selected=annotation,resolve='confirm')
            operation('rule-enable',selected=tcp,resolve='confirm')
            operation('delete',selected=tcp,resolve='confirm')
            active_route=operation('create',routed,resolve='confirm')['after']
            assert active_route['ruleCapabilities']['routeSelectors']['available'] and not active_route['ruleCapabilities']['applicationProfileSelectors']['available']
            operation('delete',selected=routed,resolve='confirm')
            out['mixed']=dict(activeProfile=active_profile,disabledProfileActiveAnnotation=opposite,activeRoute=active_route)
        path='frontend/a2-integrated-profile-rule-fixture.json' if integrated else 'frontend/a2-profile-rule-fixture.json'
        pathlib.Path(path).write_text(json.dumps(out,indent=2)+'\n')
finally:case.doCleanups()
