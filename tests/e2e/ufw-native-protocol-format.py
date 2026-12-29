#!/usr/bin/env python3
"""Read-only exact-version UFW parser/formatter cross-check in disposable test guest.

All UFW backend command calls are mocked; no firewall mutation or shell is performed.
The known any+range/list compiler caveat is checked offline ONLY.
"""
import base64
import gettext
import importlib.util
import pathlib
import subprocess
import types
from unittest import mock

gettext.install('ufw')
from ufw.parser import UFWCommandRule
from ufw.common import UFWError
import ufw.backend_iptables as ufw_backend


def validate(agent_path='/usr/local/libexec/wallforge-agent.py'):
    spec=importlib.util.spec_from_file_location('agent',pathlib.Path(agent_path))
    a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
    version=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Version}','ufw'],
                           capture_output=True,text=True,check=True).stdout.strip()
    native_spec=importlib.util.spec_from_file_location('native',pathlib.Path(__file__).with_name('safe-apply-native.py'))
    native=importlib.util.module_from_spec(native_spec);native_spec.loader.exec_module(native)
    assert version==native.expected_ufw_version()
    assert tuple(a.PORT_PROTOCOLS)==('tcp','udp','any')
    portless=('ipv6','esp','ah','igmp','gre','vrrp')
    assert tuple(a.PORTLESS_PROTOCOLS)==portless
    protocols=a.PORT_PROTOCOLS+(portless if version=='0.36.2-6' else portless[:-1])
    if version=='0.36.1-4ubuntu0.1':
        for src,dst in (('198.18.0.2/32','198.18.0.1/32'),('2001:db8:31::2/128','2001:db8:31::1/128')):
            try:UFWCommandRule('allow').parse(['allow','in','proto','vrrp','from',src,'to',dst])
            except UFWError as exc:assert exc.value=="Unsupported protocol 'vrrp'",str(exc)
            else:raise AssertionError('Jammy vendor parser unexpectedly accepts VRRP; re-audit')
        print('PASS exact Jammy vendor parser rejects VRRP for both families (offline only)',flush=True)
    count=0
    for family in (4,6):
        wildcard='0.0.0.0/0' if family==4 else '::/0'
        src='198.18.0.2/32' if family==4 else '2001:db8:31::2/128'
        dst='198.18.0.1/32' if family==4 else '2001:db8:31::1/128'
        for proto in protocols:
            if family==6 and proto in a.IPV4_ONLY_PROTOCOLS:continue
            ports=([None,'18082','18082:18084'] if proto in ('tcp','udp') else
                   [None,'18082'] if proto=='any' else [None])
            for port in ports:
                for source,destination in ((wildcard,wildcard),(src,wildcard),(wildcard,dst),(src,dst)):
                    for action in ('allow','deny','reject'):
                        argv=[action,'in','proto',proto,'from',source,'to',destination]+(['port',port] if port else [])
                        r=UFWCommandRule(action).parse(list(argv)).data['rule'];r.set_v6(family==6);r.normalize()
                        backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',
                            use_ipv6=lambda:True,rules=[r] if family==4 else [],rules6=[r] if family==6 else [])
                        with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
                            line=next(x.strip() for x in ufw_backend.UFWBackendIptables.get_status(
                                backend,show_count=True).splitlines() if x.strip().startswith('['))
                        prefix='ufw6' if family==6 else 'ufw'
                        body=ufw_backend.UFWBackendIptables._get_rules_from_formatted(
                            None,f'-A {prefix}-user-input '+r.format_rule()+'\n',prefix,'input')
                        row='### tuple ### '+' '.join([r.action,r.protocol,r.dport,r.dst,r.sport,r.src,r.direction])+'\n'+''.join(body)
                        snapshot={name:{'data':base64.b64encode(('### RULES ###\n'+(row if f==family else '')+
                                  '\n### END RULES ###\n').encode()).decode(),'mode':0o600,'gid':0}
                                  for f,name in ((4,'user.rules'),(6,'user6.rules'))}
                        bounds=port.split(':') if port else []
                        expected=a.normalized_rule(dict(family=family,action=action,protocol=proto,
                            source=source,destination=destination,portStart=int(bounds[0]) if bounds else None,
                            portEnd=int(bounds[-1]) if bounds else None),set())
                        assert a.tuple_rows(snapshot,[line])[0][1]==expected,(family,proto,port,line)
                        assert a.dry_run_matches('### RULES ###\n'+row+'### END RULES ###\n',expected),(family,proto,port,row)
                        count+=1
    typed_count=0
    for family in (4,6):
        wildcard='0.0.0.0/0' if family==4 else '::/0'
        src='198.18.0.2/32' if family==4 else '2001:db8:31::2/128'
        dst='198.18.0.1/32' if family==4 else '2001:db8:31::1/128'
        for proto in ('tcp','udp'):
            for source_ports in ([],[[23000,23000]],[[23000,23002]],[[23000,23002],[23005,23005]]):
                for dest_ports in ([],[[18080,18080]],[[18080,18082]],[[18080,18080],[18082,18084]]):
                    if not source_ports and len(dest_ports)<2:continue
                    for source,destination in ((wildcard,wildcard),(src,wildcard),(wildcard,dst),(src,dst)):
                        for action in ('allow','deny','reject'):
                            data=dict(family=family,action=action,protocol=proto,source=source,destination=destination,
                                      portStart=None,portEnd=None,sourcePorts=source_ports,destinationPorts=dest_ports)
                            expected=a.normalized_rule(data,set())
                            argv=[action,'in','proto',proto,'from',source]+(['port',a.selector_text(source_ports)] if source_ports else [])+['to',destination]+(['port',a.selector_text(dest_ports)] if dest_ports else [])
                            r=UFWCommandRule(action).parse(list(argv)).data['rule'];r.set_v6(family==6);r.normalize()
                            backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',
                                use_ipv6=lambda:True,rules=[r] if family==4 else [],rules6=[r] if family==6 else [])
                            with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
                                line=next(x.strip() for x in ufw_backend.UFWBackendIptables.get_status(
                                    backend,show_count=True).splitlines() if x.strip().startswith('['))
                            prefix='ufw6' if family==6 else 'ufw'
                            body=ufw_backend.UFWBackendIptables._get_rules_from_formatted(
                                None,f'-A {prefix}-user-input '+r.format_rule()+'\n',prefix,'input')
                            entry=' '.join([r.action,r.protocol,r.dport,r.dst,r.sport,r.src,r.direction])
                            assert a.tuple_candidate(family,entry,body)==expected,(data,entry,body)
                            assert a.projection_matches(line,expected),(data,line)
                            assert a.dry_run_matches('### RULES ###\n### tuple ### '+entry+'\n'+''.join(body)+'### END RULES ###\n',expected)
                            if dest_ports:
                                assert a.Backend.commands('create',expected,None)==[argv],(data,a.Backend.commands('create',expected,None),argv)
                            typed_count+=1
    print(f'PASS exact installed UFW {version} typed source/destination selector formatter offline variants: {typed_count}',flush=True)
    scope_count=0
    for family in (4,6):
        wildcard='0.0.0.0/0' if family==4 else '::/0'
        src='198.18.0.2/32' if family==4 else '2001:db8:31::2/128'
        dst='198.18.0.1/32' if family==4 else '2001:db8:31::1/128'
        for direction,iface in (('in','eth0'),('out',None),('out','eth0')):
            for proto in protocols:
                if family==6 and proto in a.IPV4_ONLY_PROTOCOLS:continue
                choices=([([],[]),([],[[18080,18080]]),([[23000,23000]],[[18080,18080]]),
                          ([[23000,23002],[23005,23005]],[[18080,18080],[18082,18084]])]
                         if proto in ('tcp','udp') else [([],[]),([],[[18080,18080]])] if proto=='any' else [([],[])])
                for sport,dport in choices:
                    for source,destination in ((wildcard,wildcard),(src,wildcard),(wildcard,dst),(src,dst)):
                        for action in ('allow','deny','reject'):
                            data=dict(family=family,action=action,protocol=proto,source=source,destination=destination,portStart=None,portEnd=None,direction=direction,interface=iface)
                            if sport or len(dport)>1:data.update(sourcePorts=sport,destinationPorts=dport)
                            elif dport:data['portStart'],data['portEnd']=dport[0]
                            expected=a.normalized_rule(data,set())
                            argv=[action,direction]+(['on',iface] if iface else [])+['proto',proto,'from',source]+(['port',a.selector_text(sport)] if sport else [])+['to',destination]+(['port',a.selector_text(dport)] if dport else [])
                            r=UFWCommandRule(action).parse(list(argv)).data['rule'];r.set_v6(family==6);r.normalize()
                            backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',
                                use_ipv6=lambda:True,rules=[r] if family==4 else [],rules6=[r] if family==6 else [])
                            with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
                                line=next(x.strip() for x in ufw_backend.UFWBackendIptables.get_status(
                                    backend,show_count=True).splitlines() if x.strip().startswith('['))
                            prefix='ufw6' if family==6 else 'ufw';chain='input' if direction=='in' else 'output'
                            body=ufw_backend.UFWBackendIptables._get_rules_from_formatted(None,f'-A {prefix}-user-{chain} '+r.format_rule()+'\n',prefix,chain)
                            entry=' '.join([r.action,r.protocol,r.dport,r.dst,r.sport,r.src,r.direction+('_'+iface if iface else '')])
                            assert a.tuple_candidate(family,entry,body)==expected,(data,entry,body)
                            assert a.projection_matches(line,expected),(data,line)
                            assert a.dry_run_matches('### RULES ###\n### tuple ### '+entry+'\n'+''.join(body)+'### END RULES ###\n',expected)
                            if not a.affects_protected(expected,{22,5443}):assert a.Backend.commands('create',expected,None)==[argv],(data,argv)
                            scope_count+=1
    print(f'PASS exact installed UFW {version} host direction and interface formatter offline variants: {scope_count}',flush=True)
    from ufw.parser import UFWCommandRouteRule
    route_count=0
    for family in (4,6):
        sources=['198.18.0.2/32','198.18.0.0/24'] if family==4 else ['2001:db8:31::2/128','2001:db8:31::/64']
        destinations=['198.19.0.2/32','198.19.0.0/24'] if family==4 else ['2001:db8:32::2/128','2001:db8:32::/64']
        for proto in ('tcp','udp'):
            for ingress,egress in (('eth0','eth1'),('eth1','eth0'),('wf-in','wf-out')):
                for source in sources:
                    for destination in destinations:
                        for sport,dport in (([[23000,23000]],[[18080,18080]]),
                                            ([[23000,23002]],[[18080,18082]]),
                                            ([[23000,23002],[23005,23005]],[[18080,18080],[18082,18084]])):
                            for action in ('allow','deny','reject'):
                                data=dict(family=family,action=action,protocol=proto,source=source,destination=destination,portStart=None,portEnd=None,
                                          sourcePorts=sport,destinationPorts=dport,direction='route',interface=None,inputInterface=ingress,outputInterface=egress)
                                expected=a.normalized_rule(data,set())
                                argv=['route',action,'in','on',ingress,'out','on',egress,'proto',proto,'from',source,'port',a.selector_text(sport),'to',destination,'port',a.selector_text(dport)]
                                r=UFWCommandRouteRule(action).parse(list(argv)).data['rule'];r.set_v6(family==6);r.normalize()
                                backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',
                                    use_ipv6=lambda:True,rules=[r] if family==4 else [],rules6=[r] if family==6 else [])
                                with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
                                    line=next(x.strip() for x in ufw_backend.UFWBackendIptables.get_status(
                                        backend,show_count=True).splitlines() if x.strip().startswith('['))
                                prefix='ufw6' if family==6 else 'ufw'
                                body=ufw_backend.UFWBackendIptables._get_rules_from_formatted(None,f'-A {prefix}-user-forward '+r.format_rule()+'\n',prefix,'forward')
                                entry=' '.join(['route:'+r.action,r.protocol,r.dport,r.dst,r.sport,r.src,'in_'+ingress+'!out_'+egress])
                                assert a.tuple_candidate(family,entry,body)==expected,(data,entry,body)
                                assert a.projection_matches(line,expected),(data,line)
                                assert a.dry_run_matches('### RULES ###\n### tuple ### '+entry+'\n'+''.join(body)+'### END RULES ###\n',expected)
                                assert a.Backend.commands('create',expected,None)==[argv]
                                insert=a.Backend.commands('insert',expected,2)[0]
                                assert insert==['route','insert','2',*argv[1:]]
                                assert UFWCommandRouteRule('insert').parse(list(insert)).data['rule'].position==2
                                route_count+=1
    print(f'PASS exact installed UFW {version} routed/FORWARD formatter offline variants: {route_count}',flush=True)
    annotation_count=0
    for family in (4,6):
        wildcard='0.0.0.0/0' if family==4 else '::/0'
        src='198.18.0.2/32' if family==4 else '2001:db8:31::2/128'
        dst='198.18.0.1/32' if family==4 else '2001:db8:31::1/128'
        for proto in ('tcp','udp'):
            for direction,iface in (('in',None),('in','eth0'),('out',None),('out','eth0')):
                for sport,dport in (([],[[18080,18080]]),([[23000,23000]],[[18080,18080]]),
                                     ([[23000,23002],[23005,23005]],[[18080,18080],[18082,18084]])):
                    if direction=='out' and not sport:continue
                    for source,destination in ((wildcard,wildcard),(src,dst)):
                        for action in ('allow','deny','reject'):
                            for logmode in ('none','log','log-all'):
                                for comment in (None,'Rule 42 - سلام'):
                                    if logmode=='none' and comment is None:continue
                                    data=dict(family=family,action=action,protocol=proto,source=source,destination=destination,portStart=None,portEnd=None,
                                              sourcePorts=sport,destinationPorts=dport,direction=direction,interface=iface,logMode=logmode,comment=comment)
                                    expected=a.normalized_rule(data,set())
                                    argv=[action,direction]+(['on',iface] if iface else [])+([logmode] if logmode!='none' else [])+['proto',proto,'from',source]+(['port',a.selector_text(sport)] if sport else [])+['to',destination,'port',a.selector_text(dport)]+(['comment',comment] if comment else [])
                                    assert a.Backend.commands('create',expected,None)==[argv],(data,argv)
                                    r=UFWCommandRule(action).parse(list(argv)).data['rule'];r.set_v6(family==6);r.normalize()
                                    backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',
                                        use_ipv6=lambda:True,rules=[r] if family==4 else [],rules6=[r] if family==6 else [])
                                    with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
                                        line=next(x.strip() for x in ufw_backend.UFWBackendIptables.get_status(
                                            backend,show_count=True).splitlines() if x.strip().startswith('['))
                                    prefix='ufw6' if family==6 else 'ufw';chain='input' if direction=='in' else 'output'
                                    body=ufw_backend.UFWBackendIptables._get_rules_from_formatted(None,f'-A {prefix}-user-{chain} '+r.format_rule()+'\n',prefix,chain)
                                    entry=' '.join([r.action+('_'+r.logtype if r.logtype else ''),r.protocol,r.dport,r.dst,r.sport,r.src,r.direction+('_'+iface if iface else '')])+(' comment='+r.comment if r.comment else '')
                                    assert a.tuple_candidate(family,entry,body)==expected,(data,entry,body)
                                    assert a.projection_matches(line,expected),(data,line)
                                    assert a.dry_run_matches('### RULES ###\n### tuple ### '+entry+'\n'+''.join(body)+'### END RULES ###\n',expected)
                                    if comment:assert r.get_comment()==comment and comment not in ''.join(body)
                                    annotation_count+=1
    print(f'PASS exact installed UFW {version} host logging/comment offline variants: {annotation_count}',flush=True)
    # In the exact qualified package, generic protocol + multi-port is accepted
    # by its parser but the formatter loses the selector. Never run these commands.
    for port in ('18082:18084','18082,18084'):
        r=UFWCommandRule('allow').parse(['allow','in','proto','any','from','198.18.0.2/32',
            'to','198.18.0.1/32','port',port]).data['rule']
        commands=ufw_backend.UFWBackendIptables._get_rules_from_formatted(
            None,'-A ufw-user-input '+r.format_rule()+'\n','ufw','input')
        assert all('--dport' not in cmd and '--sport' not in cmd for cmd in commands), 'Upstream compiler behavior changed; re-audit'
    for port_start,port_end in ((18082,18084),(18082,None)):
        try:a.normalized_rule(dict(family=4,action='allow',protocol='any',source='198.18.0.2/32',
            destination='198.18.0.1/32',portStart=port_start,portEnd=port_end),set())
        except a.Rejected:pass
        else:raise AssertionError('unsafe generic range accepted')
    print(f'PASS exact installed UFW {version} parser/numbered projection/kernel formatter offline variants: {count}; any range/list caveat safely refused',flush=True)
    validate_profile_catalogue(a)


def validate_profile_catalogue(a):
    """Exact installed vendor parser/list/info/formatter only; no runtime
    firewall commands. Temp synthetic fixtures are not installed profiles."""
    import tempfile
    from ufw import applications
    from ufw.backend import UFWBackend
    from ufw.frontend import UFWFrontend
    def profile(name,ports):
        return f'[{name}]\ntitle=Fixture\ndescription=Safe synthetic fixture\nports={ports}\n'.encode()
    files={'safe':profile('WF Native Safe','18080/tcp|18082:18084/udp'),
           'implicit':profile('WF Native Implicit','18090'),
           'broad':profile('WF Native Broad','any'),
           'named':profile('WF Native Named','http/tcp'),
           'protected':profile('WF Native Protected','22/tcp'),
           'duplicate-a':profile('WF Native Duplicate','18091/tcp'),
           'duplicate-z':profile('WF Native Duplicate','18092/udp'),
           'source':profile('WF Native Source','23000/udp'),
           'dest':profile('WF Native Dest','18080/tcp')}
    with tempfile.TemporaryDirectory() as temp:
        path=pathlib.Path(temp)
        for name,raw in files.items():(path/name).write_bytes(raw)
        vendor=applications.get_profiles(temp)
    assert vendor['WF Native Duplicate']['ports']=='18092/udp'
    frontend=types.SimpleNamespace(backend=types.SimpleNamespace(profiles=vendor))
    listed=UFWFrontend.get_application_list(frontend)
    assert 'WF Native Safe' in listed and 'WF Native Broad' in listed
    info=UFWFrontend.get_application_info(frontend,'WF Native Safe')
    assert '18080/tcp' in info and '18082:18084/udp' in info
    rows,issues=a.parse_profile_catalogue(files,{22,5443},frozenset({'http','www'}))
    assert not issues
    row=next(r for r in rows if r['name']=='WF Native Safe')
    assert not row['reasons']
    for name,reason in (('WF Native Implicit','implicit-protocol'),('WF Native Broad','broad-ports'),
                        ('WF Native Named','named-or-unsupported-port'),('WF Native Protected','protected-port')):
        assert name in vendor and reason in next(r for r in rows if r['name']==name)['reasons']
    assert all('duplicate-profile-name' in r['reasons'] for r in rows if r['name']=='WF Native Duplicate')
    for f,src,dst in ((4,'198.18.0.2/32','198.18.0.1/32'),(6,'2001:db8:31::2/128','2001:db8:31::1/128')):
        template=UFWCommandRule('allow').parse(['allow','in','from',src,'to',dst,'app','WF Native Safe']).data['rule']
        expanded=UFWBackend.get_app_rules_from_template(frontend.backend,template)
        observed=[]
        for r in expanded:
            r.set_v6(f==6);r.normalize()
            observed.append(dict(protocol=r.protocol,ports=[[int(x.split(':')[0]),int(x.split(':')[-1])] for x in r.dport.split(',')],implicitProtocol=False))
            assert "dapp_WF%20Native%20Safe" in r.format_rule()
        assert observed==row['numericExpansion'],(observed,row)
        # Native grouping omits action, despite physically separate members.
        expanded[1].set_action('deny')
        plain=UFWCommandRule('allow').parse(['allow','in','proto','tcp','from',src,'to',dst,'port','18081']).data['rule']
        plain.set_v6(f==6);plain.normalize()
        physical=[expanded[0],plain,expanded[1]]
        backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',use_ipv6=lambda:True,
                                      rules=physical if f==4 else [],rules6=physical if f==6 else [],get_rules=lambda:physical)
        with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
            numbered=ufw_backend.UFWBackendIptables.get_status(backend,show_count=True)
        assert len([l for l in numbered.splitlines() if l.strip().startswith('[')])==2
        assert 'DENY' not in numbered and UFWBackend.get_rules_count(backend,f==6)==2
        assert len(ufw_backend.UFWBackendIptables.get_app_rules_from_system(backend,expanded[0],f==6))==2
    # A2 accepts only one explicit numeric singleton destination component.
    qualified=[dict(r,available=not r['reasons']) for r in rows]
    context=a.profile_rule_bindings(dict(available=True,catalogSha256='c'*64,items=qualified))
    assert 'WF Native Safe' not in context['profiles']
    count=0
    for f,src,dst in ((4,'198.18.0.2/32','198.18.0.1/32'),(6,'2001:db8:31::2/128','2001:db8:31::1/128')):
        for name in ('WF Native Dest','WF Native Source'):
            binding=context['profiles'][name]
            for action in ('allow','deny','reject'):
                expected=a.normalized_rule(dict(binding,family=f,action=action,source=src,destination=dst),{22,5443})
                argv=[action,'in','from',src,'to',dst,'app',name]
                assert a.Backend.commands('create',expected,None)==[argv]
                template=UFWCommandRule(action).parse(argv).data['rule']
                expanded=UFWBackend.get_app_rules_from_template(frontend.backend,template)
                assert len(expanded)==1
                r=expanded[0];r.set_v6(f==6);r.normalize()
                backend=types.SimpleNamespace(dryrun=False,iptables='mock',ip6tables='mock',use_ipv6=lambda:True,
                    rules=[r] if f==4 else [],rules6=[r] if f==6 else [],get_rules=lambda:[r])
                with mock.patch.object(ufw_backend,'cmd',return_value=(0,'')):
                    line=next(x.strip() for x in ufw_backend.UFWBackendIptables.get_status(backend,show_count=True).splitlines() if x.strip().startswith('['))
                prefix='ufw6' if f==6 else 'ufw'
                body=ufw_backend.UFWBackendIptables._get_rules_from_formatted(None,f'-A {prefix}-user-input '+r.format_rule()+'\n',prefix,'input')
                entry=' '.join((r.action,r.protocol,r.dport,r.dst,r.sport,r.src,name.replace(' ','%20'),'-',r.direction))
                assert a.tuple_candidate(f,entry,body,context['profiles'])==expected,(entry,body)
                assert a.projection_matches(line,expected),(line,expected)
                assert a.dry_run_matches('### RULES ###\n### tuple ### '+entry+'\n'+''.join(body)+'### END RULES ###\n',expected)
                count+=1
    assert count==12
    print('PASS 12 exact installed single-component A2 profile tuple/projection/renderer variants',flush=True)
    dual=UFWCommandRule('allow').parse(['allow','in','from','198.18.0.2/32','app','WF Native Source','to','198.18.0.1/32','app','WF Native Dest']).data['rule']
    result=UFWBackend.get_app_rules_from_template(frontend.backend,dual)
    assert len(result)==1 and result[0].protocol=='udp' and result[0].dport=='18080'
    print('PASS exact installed UFW application list/info/numeric expansion; broad/named/protected/duplicate unavailable; hidden different-action groups and dual-profile incompatible-protocol caveat observed offline only',flush=True)


if __name__=='__main__':validate()
