import importlib.util
import os
import stat
import pathlib
import tempfile
import unittest
import copy
import time
from unittest import mock
from types import SimpleNamespace

spec=importlib.util.spec_from_file_location('agent',pathlib.Path(__file__).parents[2]/'ops/agent/wallforge-agent.py')
a=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)


STOCK_DEFAULTS="""IPV6=yes
DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
DEFAULT_APPLICATION_POLICY="SKIP"
MANAGE_BUILTINS=no
IPT_SYSCTL=/etc/ufw/sysctl.conf
IPT_MODULES=""
"""
STOCK_CONF="# stock active fixture\nENABLED=yes\nLOGLEVEL=low\n"

# Independent positive fixture taken from Ubuntu UFW 0.36.2-6 archive
# /etc/ufw/sysctl.conf active lines, not generated from the product map.
STOCK_POLICY="""#net/ipv4/ip_forward=1
net/ipv4/conf/all/accept_redirects=0
net/ipv4/conf/default/accept_redirects=0
net/ipv6/conf/all/accept_redirects=0
net/ipv6/conf/default/accept_redirects=0
net/ipv4/icmp_echo_ignore_broadcasts=1
net/ipv4/icmp_ignore_bogus_error_responses=1
net/ipv4/icmp_echo_ignore_all=0
net/ipv4/conf/all/log_martians=0
net/ipv4/conf/default/log_martians=0
"""

def rule(port=18080,family=4,action='allow'):
    net='0.0.0.0/0' if family==4 else '::/0'
    return dict(family=family,action=action,protocol='tcp',source=net,destination=net,portStart=port,portEnd=port)


class Backend:
    def __init__(self):self.list=[rule(22)];self.failure=False;self.drift=False;self.restore_failure=False;self.live_valid=True;self.live_extra=False;self.restored_files=None
    def status(self):
        def line(i,r):
            v6=' (v6)' if r['family']==6 else ''
            port=a.port_display(r)
            dest=port+('/'+r['protocol'] if r['protocol']!='any' else '') if r['portStart'] is not None else 'Anywhere'+('/'+r['protocol'] if r['protocol']!='any' else '')
            return f"[{i:2}] {dest}{v6}     {r['action'].upper()} IN    Anywhere{v6}"
        return [line(i,r) for i,r in enumerate(self.list,1)]
    def snapshot(self):return {'rules':copy.deepcopy(self.list)}
    def entries(self,snapshot,lines):return [(rule['family'],rule,rule) for rule in snapshot['rules']]
    def protected_ports(self):return {22,2222,5443}
    def rule_version(self):return a.QUALIFIED_UFW_VERSION
    def rule_interfaces(self):return {'eth0':2,'wf-other':3}
    def interface_bindings(self,*rules):return a.Backend.interface_bindings(self,*rules)
    def route_reload_policy(self):return dict(digest='a'*64,ipv6=True,configuredDefaultPolicy='drop')
    def route_live_snapshot(self,policy):
        a.require(policy is not None and self.live_valid,'simulated live policy drift')
        return {str(f):[copy.deepcopy(r) for r in self.list if r['family']==f and a.route_rule(r)]+(['external'] if self.live_extra else []) for f in (4,6)}
    def route_guard(self,snapshot,lines,host=False):
        policy=self.route_reload_policy();live=self.route_live_snapshot(policy)
        a.require(live=={str(f):[r for r in snapshot['rules'] if r['family']==f and a.route_rule(r)] for f in (4,6)},
                  'simulated live route mismatch')
        result=dict(reloadPolicyDigest=policy['digest'],chains=live)
        if host:result['hostChains']={str(f):[copy.deepcopy(r) for r in self.list if r['family']==f and not a.route_rule(r)] for f in (4,6)}
        return result
    def verify_route_reload_guard(self,guard):return a.Backend.verify_route_reload_guard(self,guard)
    def restore_files(self,snapshot):self.restored_files=copy.deepcopy(snapshot)
    def reload_restored(self,snapshot,guard=None,after_guard=None):
        if guard is None:self.require_no_live_routed_rules()
        else:
            current=self.verify_route_reload_guard(guard)
            if after_guard is not None:a.require(current in (guard['chains'],after_guard['chains']),'simulated live chain drift')
        self.restore(snapshot)
    def forwarding_state(self,family,interface=None):return True
    def global_forwarding(self):return a.Backend.global_forwarding(self)
    def route_bindings(self,*rules):return a.Backend.route_bindings(self,*rules)
    def has_annotations(self,snapshot):return any(a.annotated_rule(r) for r in snapshot['rules'])
    def profile_context(self):return None
    def has_live_profiles(self):return False
    def has_profiles(self,snapshot):return any(a.profile_rule(r) for r in snapshot['rules'])
    def has_live_annotations(self):return False
    def has_live_forward(self):return self.live_extra or any(a.route_rule(r) for r in self.list)
    def has_routed_rules(self,snapshot):return any(a.route_rule(r) for r in snapshot['rules'])
    def has_live_routed_rules(self):return self.live_extra or any(a.route_rule(r) for r in self.list)
    def require_no_live_routed_rules(self):return a.Backend.require_no_live_routed_rules(self)
    def verify_protocol(self,r):
        if a.expanded_rule(r):a.require(a.qualified_ufw_protocol(self.rule_version(),r['protocol']),'Expanded protocol not qualified for installed UFW version.')
    def validate_syntax(self,op,r,index,before):return None
    def apply(self,op,r,index,before):
        if op=='create':
            at=next((i for i,x in enumerate(self.list) if x['family']>r['family']),len(self.list));self.list.insert(at,r)
        elif op=='insert':self.list.insert(index-1,r)
        elif op=='update':self.list[index-1]=r
        else:self.list.pop(index-1)
        if self.failure:raise a.Rejected('simulated failure after mutation')
        if self.drift:self.list.append(rule(7777))
    def restore(self,snapshot):
        if self.restore_failure:raise a.Rejected('simulated restore failure')
        self.list=copy.deepcopy(snapshot['rules'])


class AuthoritativeTupleTests(unittest.TestCase):
    def config(self,rows4,rows6):
        import base64
        return {name:{'data':base64.b64encode(('### RULES ###\n'+'\n'.join(rows)+'\n### END RULES ###\n').encode()).decode(),'mode':0o600,'gid':0}
                for name,rows in [('user.rules',rows4),('user6.rules',rows6)]}
    def test_ipv4_ipv6_authoritative_and_projection_mismatch(self):
        v4=['### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in','-A ufw-user-input -p tcp --dport 22 -j ACCEPT']
        v6=['### tuple ### deny udp 18080:18082 ::/0 any 2001:db8::2/128 in','-A ufw6-user-input -p udp -m multiport --dports 18080:18082 -s 2001:db8::2/128 -j DROP']
        lines=['[ 1] 22/tcp ALLOW IN    Anywhere','[ 2] 18080:18082/udp DENY IN    2001:db8::2']
        snapshot=self.config(v4,v6)
        entries=a.tuple_rows(snapshot,lines)
        self.assertEqual(entries[1][1],dict(family=6,action='deny',protocol='udp',source='2001:db8::2/128',destination='::/0',portStart=18080,portEnd=18082))
        data=a.structured_rows(snapshot,lines,{22,5443},entries)
        self.assertEqual(data['rules'][1]['family'],'ipv6');self.assertEqual(data['rules'][1]['destinationPort'],'18080:18082')
        self.assertTrue(data['rules'][0]['protected'])
        changed=self.config(v4,v6[:1]+['-A ufw6-user-input -p udp --dport 1 -j ACCEPT'])
        self.assertIsNone(a.tuple_rows(changed,lines)[1][1])
        self.assertIsNone(a.tuple_rows(snapshot,lines[:1]+['[ 2] 18080:18082/udp ALLOW IN    2001:db8::2'])[1][1])
        self.assertTrue(all(x[0] is None for x in a.tuple_rows(snapshot,lines[:1])))
    def test_any_single_and_portless_exact_tuple_body_projection(self):
        v4=['### tuple ### reject any 18080 0.0.0.0/0 any 198.18.0.2/32 in',
            '-A ufw-user-input -p tcp --dport 18080 -s 198.18.0.2/32 -j REJECT --reject-with tcp-reset',
            '-A ufw-user-input -p udp --dport 18080 -s 198.18.0.2/32 -j REJECT',
            '### tuple ### allow ipv6 any 0.0.0.0/0 any 198.18.0.2/32 in',
            '-A ufw-user-input -p ipv6 -s 198.18.0.2/32 -j ACCEPT',
            '### tuple ### deny any any 0.0.0.0/0 any 0.0.0.0/0 in',
            '-A ufw-user-input -j DROP']
        v6=['### tuple ### allow gre any ::/0 any 2001:db8::2/128 in',
            '-A ufw6-user-input -p gre -s 2001:db8::2/128 -j ACCEPT',
            '### tuple ### deny esp any ::/0 any ::/0 in',
            '-A ufw6-user-input -p esp -j DROP']
        lines=['[ 1] 18080 REJECT IN   198.18.0.2','[ 2] Anywhere ALLOW IN   198.18.0.2/ipv6',
               '[ 3] Anywhere DENY IN   Anywhere','[ 4] Anywhere (v6) ALLOW IN   2001:db8::2/gre',
               '[ 5] Anywhere/esp (v6) DENY IN   Anywhere/esp (v6)']
        snap=self.config(v4,v6);entries=a.tuple_rows(snap,lines)
        self.assertEqual([r[1]['protocol'] for r in entries],['any','ipv6','any','gre','esp'])
        data=a.structured_rows(snap,lines,{22,5443},entries)
        self.assertFalse(data['rules'][0]['protected']);self.assertEqual(data['rules'][0]['destinationPort'],'18080')
        self.assertIsNone(data['rules'][1]['destinationPort']);self.assertIsNone(data['rules'][1]['sourcePort'])
        self.assertTrue(data['rules'][2]['protected']);self.assertEqual(data['rules'][2]['destinationPort'],'any')
        self.assertFalse(data['rules'][3]['protected']);self.assertEqual(data['rules'][3]['family'],'ipv6')
        wrong=list(lines);wrong[3]='[ 4] Anywhere (v6) ALLOW IN   2001:db8::2/esp'
        self.assertIsNone(a.tuple_rows(snap,wrong)[3][1])
        # Exact upstream bug: accepted any+range tuple but generated body has no ports.
        bad=self.config(['### tuple ### allow any 18080:18082 0.0.0.0/0 any 198.18.0.2/32 in',
                         '-A ufw-user-input -s 198.18.0.2/32 -j ACCEPT'],[])
        self.assertIsNone(a.tuple_rows(bad,['[ 1] 18080:18082 ALLOW IN   198.18.0.2'])[0][1])
        truncated=self.config(v4[:2],[])
        self.assertIsNone(a.tuple_rows(truncated,lines[:1])[0][1])
    def test_family_and_protocol_capability_shapes(self):
        data=a.rule_capabilities(a.QUALIFIED_UFW_VERSION)
        self.assertTrue(data['expandedAvailable'])
        self.assertEqual(next(x for x in data['protocols'] if x['protocol']=='ipv6')['families'],[4])
        self.assertFalse(a.rule_capabilities('0.36.2-7')['expandedAvailable'])
        self.assertFalse(a.rule_capabilities(None)['expandedAvailable'])
        jammy=a.rule_capabilities(a.JAMMY_UFW_VERSION)
        self.assertEqual(jammy['qualifiedUfwVersion'],a.JAMMY_UFW_VERSION)
        self.assertTrue(jammy['expandedAvailable']);self.assertEqual(len(jammy['protocols']),len(data['protocols']))
        self.assertEqual([x['protocol'] for x in jammy['protocols'] if not x['available']],['vrrp'])
        self.assertTrue(next(x for x in data['protocols'] if x['protocol']=='vrrp')['available'])
        for unqualified in ('0.36.1-4build1','0.36.1-4ubuntu0.2','0.36.1-4ubuntu0.1-custom'):
            result=a.rule_capabilities(unqualified)
            self.assertEqual(result['qualifiedUfwVersion'],a.QUALIFIED_UFW_VERSION)
            self.assertFalse(result['expandedAvailable'])

    def test_comments_application_and_duplicate_identity(self):
        one=['### tuple ### allow tcp 18080 0.0.0.0/0 any 0.0.0.0/0 in','-A ufw-user-input -p tcp --dport 18080 -j ACCEPT']
        other=['### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=636f6d6d656e74','-A ufw-user-input -p tcp --dport 443 -j ACCEPT']
        lines=['[ 1] 18080/tcp ALLOW IN    Anywhere','[ 2] 18080/tcp ALLOW IN    Anywhere','[ 3] 443/tcp ALLOW IN    Anywhere # comment']
        snap=self.config(one+one+other,[])
        result=a.structured_rows(snap,lines,{22},a.tuple_rows(snap,lines))
        self.assertNotEqual(result['rules'][0]['identity'],result['rules'][1]['identity'])
        self.assertFalse(result['rules'][2]['manageable']);self.assertIsNone(result['rules'][2]['rule'])

    def test_annotations_strict_schema_projection_and_body(self):
        base=rule()
        for bad in ('comment','log-all','in','delete','a!','a#b','a\nb','a\u200cb','x'*97,' a','a ',
                    'a"b',"a'b",'a;b','a\\b','\ud800'):
            with self.assertRaises((a.Rejected,UnicodeError)):a.normalized_rule(dict(base,logMode='log',comment=bad),set())
        for data in (dict(base,logMode='log'),dict(base,comment='hello'),dict(base,logMode='unknown',comment=None),
                     dict(base,protocol='any',logMode='log',comment=None),dict(rule(22),logMode='log',comment=None)):
            with self.assertRaises(a.Rejected):a.normalized_rule(data,{22})
        self.assertEqual(a.normalized_rule(dict(base,logMode='none',comment=None),set()),base)
        r=a.normalized_rule(dict(base,logMode='log',comment='Rule 42 - سلام'),set())
        self.assertEqual(a.Backend.commands('create',r,None)[0],
                         ['allow','in','log','proto','tcp','from','0.0.0.0/0','to','0.0.0.0/0','port','18080','comment','Rule 42 - سلام'])
        entry='allow_log tcp 18080 0.0.0.0/0 any 0.0.0.0/0 in comment='+r['comment'].encode().hex()
        bodies=['-A ufw-user-logging-input -p tcp --dport 18080 -m conntrack --ctstate NEW -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "',
                '-A ufw-user-logging-input -p tcp --dport 18080 -j RETURN',
                '-A ufw-user-input -p tcp --dport 18080 -j ufw-user-logging-input',
                '-A ufw-user-input -p tcp --dport 18080 -j ACCEPT']
        self.assertEqual(a.tuple_candidate(4,entry,bodies),r)
        self.assertTrue(a.projection_matches('[ 1] 18080/tcp ALLOW IN    Anywhere       (log) # '+r['comment'],r))
        self.assertFalse(a.projection_matches('[ 1] 18080/tcp ALLOW IN    Anywhere       (log-all) # '+r['comment'],r))
        for bad in (bodies[:-1],bodies[::-1],[bodies[0].replace('3/min','4/min'),*bodies[1:]], [bodies[0].replace('NEW','ESTABLISHED'),*bodies[1:]]):
            self.assertIsNone(a.tuple_candidate(4,entry,bad))
        for bad in (entry+'0',entry[:-2]+'ff',entry.replace('comment=','comment=GG')):
            self.assertIsNone(a.tuple_candidate(4,bad,bodies))
        snap=self.config(['### tuple ### '+entry,*bodies],[])
        self.assertTrue(a.Backend.has_annotations(snap))
        names=['ufw-user-input','ufw-user-output','ufw-user-logging-input','ufw-user-logging-output','ufw-user-logging-forward']
        output='\n'.join(['-N '+n for n in names]+[line.replace('-p tcp --dport','-p tcp -m tcp --dport') for line in bodies])
        entries=a.tuple_rows(snap,['[ 1] 18080/tcp ALLOW IN    Anywhere       (log) # '+r['comment']])
        chains=a.annotation_host_snapshot(4,output,entries,snap)
        self.assertEqual(len(chains['ufw-user-logging-input']),2)
        for drift in (output+'\n-A ufw-user-logging-input -j RETURN',output.replace(' --ctstate NEW',' --ctstate ESTABLISHED'),
                      output.replace(bodies[3].replace('-p tcp --dport','-p tcp -m tcp --dport'),''),
                      output+'\n-A unknown -j ufw-user-logging-input',output+'\n-A unknown -g ufw-user-logging-input',
                      output.replace('-m conntrack --ctstate NEW -m limit --limit 3/min --limit-burst 10','-m limit --limit 3/min --limit-burst 10 -m conntrack --ctstate NEW')):
            with self.assertRaises(a.Rejected):a.annotation_host_snapshot(4,drift,entries,snap)
        self.assertTrue(a.overlaps(base,r))
        self.assertEqual(a.owned_logging_chains(4,'-A ufw-user-logging-input -j RETURN'),['-A ufw-user-logging-input -j RETURN'])
        self.assertEqual(len(a.owned_logging_chains(4,'-A ufw-user-logging-input -j RETURN\n-A ufw-user-logging-input -j RETURN')),2)
        self.assertEqual(a.owned_logging_chains(4,'-A external -g ufw-user-logging-input'),['-A external -g ufw-user-logging-input'])
        self.assertTrue(a.Backend.has_annotations(self.config(['-I ufw-user-logging-input -j RETURN'],[])))

    def test_route_snapshot_opaque_reference_and_live_body_order(self):
        v4=['### tuple ### route:allow tcp 18080 198.19.0.2/32 23000:23002 198.18.0.2/32 in_eth0!out_wf-other',
            '-A ufw-user-forward -i eth0 -o wf-other -p tcp -m multiport --dports 18080 -m multiport --sports 23000:23002 -d 198.19.0.2/32 -s 198.18.0.2/32 -j ACCEPT']
        snap=self.config(v4,[])
        good=a.tuple_candidate(4,v4[0][len('### tuple ### '):],v4[1:])
        self.assertIsNotNone(good)
        entries=[(4,good,[v4[0][len('### tuple ### '):],v4[1:]])]
        self.assertEqual(a.route_snapshot_rules(snap,entries),{4:[good],6:[]})
        self.assertTrue(a.Backend.has_routed_rules(snap))
        for line in ('  --append ufw-user-forward -j ACCEPT',' -A FORWARD -j ACCEPT',
                     '### tuple ### route:opaque proto any', ' -I ufw6-user-forward -j DROP'):
            opaque=self.config([line],[])
            self.assertTrue(a.Backend.has_routed_rules(opaque))
            with self.assertRaises(a.Rejected):a.route_snapshot_rules(opaque,[])
        self.assertFalse(a.Backend.has_routed_rules(self.config([':ufw-user-forward - [0:0]'],[])))
        live='-A ufw-user-forward -s 198.18.0.2/32 -d 198.19.0.2/32 -i eth0 -o wf-other -p tcp -m multiport --dports 18080 -m multiport --sports 23000:23002 -j ACCEPT'
        self.assertEqual(a.live_route_rule(4,live),good)
        for wrong in (live+' -m comment --comment unknown',live.replace('-m multiport','-m tcp',1),
                      live.replace(' -o wf-other',''),live.replace('--sports 23000:23002','--sports 23002:23000')):
            with self.assertRaises(a.Rejected):a.live_route_rule(4,wrong)
        v6='-A ufw6-user-forward -s 2001:db8:40::2/128 -d 2001:db8:41::2/128 -i eth0 -o wf-other -p udp -m udp --sport 23000 --dport 18080 -j REJECT --reject-with icmp6-port-unreachable'
        self.assertEqual(a.live_route_rule(6,v6)['action'],'reject')
        with self.assertRaises(a.Rejected):a.live_route_rule(6,v6.replace('icmp6-port-unreachable','icmp6-adm-prohibited'))
        with mock.patch.object(a.Backend,'route_reload_policy',return_value=dict(digest='a'*64)),mock.patch.object(a.Backend,'route_live_snapshot',return_value={'4':[live],'6':[]}),mock.patch.object(a.Backend,'entries',return_value=entries):
            self.assertEqual(a.Backend().route_guard(snap,[])['chains'],{'4':[live],'6':[]})
        for altered in ([live,live],[],[live.replace('23000:23002','23001:23003')]):
            with mock.patch.object(a.Backend,'route_reload_policy',return_value=dict(digest='a'*64)),mock.patch.object(a.Backend,'route_live_snapshot',return_value={'4':altered,'6':[]}),mock.patch.object(a.Backend,'entries',return_value=entries):
                with self.assertRaises(a.Rejected):a.Backend().route_guard(snap,[])

    def test_actual_live_reload_reader_refuses_scalar_drift_before_filter_inspection(self):
        import io
        expected={line.split('=')[0]:line.split('=')[1] for line in STOCK_POLICY.splitlines() if line and not line.startswith('#')}
        values=dict(expected)
        def fake_open(path,mode):
            self.assertEqual(mode,'rb')
            key=str(path).removeprefix('/proc/sys/')
            self.assertIn(key,values)
            return io.BytesIO((values[key]+'\n').encode())
        backend=a.Backend()
        with mock.patch.object(a.pathlib.Path,'open',fake_open),mock.patch.object(backend,'rule_version',return_value=a.QUALIFIED_UFW_VERSION),mock.patch.object(a,'run_fixed',return_value='filter fixture') as run,mock.patch.object(a,'stock_live_filter',return_value=[]) as parse:
            self.assertEqual(backend.route_live_snapshot(dict(digest='a'*64)),{'4':[],'6':[]})
            self.assertEqual(run.call_args_list,[mock.call('/usr/sbin/iptables',['-S'],timeout=5),mock.call('/usr/sbin/ip6tables',['-S'],timeout=5)])
            self.assertEqual(parse.call_count,2);run.reset_mock()
            values['net/ipv4/icmp_echo_ignore_all']='1'
            with self.assertRaisesRegex(a.Rejected,'Live UFW reload sysctl differs'):backend.route_live_snapshot(dict(digest='a'*64))
            run.assert_not_called()

    def test_live_owned_route_presence_ignores_normal_ufw_jump_and_blocks_direct_entries(self):
        table='-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N ufw-user-forward\n-A FORWARD -j ufw-user-forward\n'
        self.assertFalse(a.has_live_owned_route_entries(table))
        for line in ('-A ufw-user-forward -p tcp -j DROP','--append ufw6-user-forward -j ACCEPT','-A ufw6-user-forward -j DROP'):
            self.assertTrue(a.has_live_owned_route_entries(table+line+'\n'))
        with self.assertRaises(a.Rejected):a.has_live_owned_route_entries('unverified output')
        with mock.patch.object(a,'run_fixed',side_effect=[table,table+'-A ufw6-user-forward -j DROP\n']) as run:
            self.assertTrue(a.Backend().has_live_routed_rules())
            self.assertEqual(run.call_args_list,[mock.call('/usr/sbin/iptables',['-S'],timeout=5),mock.call('/usr/sbin/ip6tables',['-S'],timeout=5)])

    def test_stock_live_filter_checks_default_policies_and_generated_chains(self):
        for family in (4,6):
            prefix='ufw' if family==4 else 'ufw6'
            lines=['-P INPUT DROP','-P FORWARD DROP','-P OUTPUT ACCEPT','-N '+prefix+'-user-forward']
            for direction,target in (('input','DROP'),('output','ACCEPT'),('forward','DROP')):
                lines.append('-N '+prefix+'-reject-'+direction)
                name=prefix+'-track-'+direction;lines.append('-N '+name)
                if target=='ACCEPT':lines.extend('-A '+name+' -p '+p+' -m conntrack --ctstate NEW -j ACCEPT' for p in ('tcp','udp'))
                name=prefix+'-skip-to-policy-'+direction;lines.extend(['-N '+name,'-A '+name+' -j '+target])
            table='\n'.join(lines)
            self.assertEqual(a.stock_live_filter(family,table),[])
            for bad in (table.replace('-P FORWARD DROP','-P FORWARD ACCEPT'),
                        table.replace('-j DROP','-j ACCEPT',1),
                        table.replace('--ctstate NEW','--ctstate ESTABLISHED',1),
                        table+'\n-A '+prefix+'-reject-forward -j REJECT'):
                with self.assertRaises(a.Rejected):a.stock_live_filter(family,bad)

class SshRuntimeTests(unittest.TestCase):
    def test_fixed_runtime_missing_existing_and_insecure_paths(self):
        with tempfile.TemporaryDirectory() as work:
            run=pathlib.Path(work)/'run';run.mkdir(mode=0o755)
            outside=pathlib.Path(work)/'outside';outside.mkdir(mode=0o700)
            child=run/'sshd';real_fstat=os.fstat
            def owned(fd):
                actual=real_fstat(fd)
                return SimpleNamespace(st_uid=0,st_gid=0,st_mode=actual.st_mode)
            with mock.patch.object(a.os,'fstat',side_effect=owned):
                old=os.umask(0o077)
                try:a.ensure_sshd_runtime(run)
                finally:os.umask(old)
                self.assertEqual(stat.S_IMODE(child.stat().st_mode),0o755)
                child.chmod(0o700);a.ensure_sshd_runtime(run)
                self.assertEqual(stat.S_IMODE(child.stat().st_mode),0o700)
                child.rmdir();child.symlink_to(outside,target_is_directory=True)
                with self.assertRaises(a.Rejected):a.ensure_sshd_runtime(run)
                self.assertEqual(stat.S_IMODE(outside.stat().st_mode),0o700)
                child.unlink();child.mkdir();child.chmod(0o777)
                with self.assertRaises(a.Rejected):a.ensure_sshd_runtime(run)
                child.rmdir();run.chmod(0o777)
                with self.assertRaises(a.Rejected):a.ensure_sshd_runtime(run)
                self.assertFalse(child.exists())
                run.chmod(0o755);alias=pathlib.Path(work)/'alias';alias.symlink_to(run,target_is_directory=True)
                with self.assertRaises(a.Rejected):a.ensure_sshd_runtime(alias)
            with mock.patch.object(a.os,'fstat',return_value=SimpleNamespace(st_uid=1000,st_gid=0,st_mode=stat.S_IFDIR|0o755)):
                with self.assertRaises(a.Rejected):a.ensure_sshd_runtime(run)
            self.assertFalse(child.exists())

    def test_configured_and_actual_socket_ports_preserved_fail_closed(self):
        with mock.patch.object(a.pathlib.Path,'exists',return_value=True),mock.patch.object(a,'ensure_sshd_runtime') as provision, mock.patch.object(a,'run_fixed',side_effect=['port 2222\n','LISTEN 0 4096 0.0.0.0:2223 0.0.0.0:* users:(("systemd",pid=1,fd=1))\n']) as run:
            self.assertEqual(a.DockerLabBackend().protected_ports(),{22,2222,2223,5443,5444})
            provision.assert_called_once_with();self.assertEqual(run.call_args_list[0],mock.call('/usr/sbin/sshd',['-T']))
        with mock.patch.object(a.pathlib.Path,'exists',return_value=True),mock.patch.object(a,'ensure_sshd_runtime'),mock.patch.object(a,'run_fixed',side_effect=a.Rejected('invalid ssh configuration')):
            with self.assertRaises(a.Rejected):a.DockerLabBackend().protected_ports()


class SafeApplyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.backend=Backend();self.now=10;self.boot='boot-a'
        self.agent=a.SafeApply(self.backend,pathlib.Path(self.temp.name),lambda:self.now,lambda:1000+self.now,lambda:self.boot)
    def tearDown(self):self.temp.cleanup()
    def preview(self,r=None,op='create',index=None,actor='alice'):
        change={'operation':op,'index':index,'rule':r}
        if op in ('update','delete'):
            inv=self.agent.rule_inventory();change.update(snapshot=inv['snapshot'],identity=next(row['identity'] for row in inv['rules'] if row['position']==index))
        return self.agent.dispatch(actor,{'op':'preview','actor':actor,'change':change})
    def change(self,op,cid,actor='alice'):
        return self.agent.dispatch(actor,{'op':op,'actor':actor,'changeId':cid})
    def apply(self,r=None):
        p=self.preview(r or rule());return p['changeId'],self.change('apply',p['changeId'])
    def test_expanded_protocol_protection_and_no_broad_any_range(self):
        for proto in ('any','tcp','udp'):
            with self.subTest(proto=proto),self.assertRaises(a.Rejected):
                self.preview(dict(rule(),protocol=proto,portStart=None,portEnd=None))
        for proto in ('icmp','icmpv6','sctp','41','tcp;id'):
            with self.subTest(proto=proto),self.assertRaises(a.Rejected):
                self.preview(dict(rule(),protocol=proto,portStart=None,portEnd=None))
        for r in (dict(rule(),protocol='any',portEnd=18082),
                  dict(rule(),protocol='any',portStart=22,portEnd=22),
                  dict(rule(),protocol='gre'),
                  dict(rule(family=6),protocol='ipv6',portStart=None,portEnd=None),
                  dict(rule(family=6),protocol='igmp',portStart=None,portEnd=None),
                  dict(rule(),portStart=None)):
            with self.assertRaises(a.Rejected):self.preview(r)
        # Rejection occurs before fixed argv/dry-run too.
        with self.assertRaises(a.Rejected):a.Backend.commands('create',dict(rule(),protocol='any',portEnd=18082),None)
        self.assertEqual(a.Backend.commands('create',dict(rule(),protocol='gre',portStart=None,portEnd=None),None),
                         [['allow','in','proto','gre','from','0.0.0.0/0','to','0.0.0.0/0']])
        for proto in a.PORTLESS_PROTOCOLS:
            for family in ((4,) if proto in a.IPV4_ONLY_PROTOCOLS else (4,6)):
                r=dict(rule(family=family),protocol=proto,portStart=None,portEnd=None)
                p=self.preview(r);cid=p['changeId'];self.change('apply',cid);self.change('rollback',cid)
        r=dict(rule(),protocol='any')
        cid,_=self.apply(r);self.change('confirm',cid)
        with self.assertRaises(a.Rejected):self.preview(rule())
        with self.assertRaises(a.Rejected):self.preview(dict(rule(),protocol='udp'))
        self.assertEqual(self.backend.list[-1],r)
    def test_host_direction_interface_and_management_protection(self):
        incoming=dict(rule(),direction='in',interface='eth0')
        outgoing=dict(rule(),direction='out',interface='eth0',portStart=None,portEnd=None,
                      sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080]])
        self.assertEqual(a.normalized_rule(dict(rule(),direction='in',interface=None),{22}),rule())
        self.assertEqual(a.Backend.commands('create',incoming,None),
                         [['allow','in','on','eth0','proto','tcp','from','0.0.0.0/0','to','0.0.0.0/0','port','18080']])
        self.assertEqual(a.Backend.commands('create',outgoing,None),
                         [['allow','out','on','eth0','proto','tcp','from','0.0.0.0/0','port','23000:23002','to','0.0.0.0/0','port','18080']])
        for bad in (dict(incoming,interface='lo'),dict(incoming,interface='eth0+'),dict(incoming,interface='eth0:0'),
                    dict(incoming,interface='!eth0'),dict(incoming,interface='e'*16),dict(incoming,interface='absent'),
                    dict(incoming,direction='route'),dict(incoming,portStart=22,portEnd=22),
                    dict(rule(),direction='out',interface=None),dict(outgoing,sourcePorts=[]),
                    dict(outgoing,destinationPorts=[]),dict(outgoing,sourcePorts=[[21,23]]),
                    dict(outgoing,destinationPorts=[[5442,5444]]),dict(outgoing,protocol='any'),
                    dict(rule(),direction='out',interface='eth0',protocol='gre',portStart=None,portEnd=None)):
            with self.subTest(bad=bad),self.assertRaises(a.Rejected):self.preview(bad)
        self.assertFalse(a.overlaps(incoming,outgoing))
        self.assertFalse(a.overlaps(incoming,dict(incoming,interface='wf-other')))
        self.assertTrue(a.overlaps(incoming,rule()))
        self.assertTrue(a.overlaps(outgoing,dict(outgoing,interface=None)))
        self.backend.rule_version=lambda:'0.36.2-7'
        with self.assertRaises(a.Rejected):self.preview(incoming)
        self.backend.rule_version=lambda:a.QUALIFIED_UFW_VERSION
        cid,_=self.apply(outgoing);self.change('confirm',cid)
        cid,_=self.apply(incoming);self.change('rollback',cid)
        inventory=self.agent.rule_inventory()
        row=next(x for x in inventory['rules'] if x['rule']==outgoing)
        self.assertEqual((row['direction'],row['interface']),('out','eth0'))
        self.backend.rule_interfaces=lambda:{}
        row=next(x for x in self.agent.rule_inventory()['rules'] if x['rule']==outgoing)
        self.assertFalse(row['manageable'])
    def test_interface_binding_preflight_apply_confirm_and_kernel(self):
        r=dict(rule(),direction='in',interface='eth0')
        p=self.preview(r);cid=p['changeId'];self.assertEqual(p['interfaceBindings'],{'eth0':2})
        self.backend.rule_interfaces=lambda:{'eth0':5}
        with self.assertRaises(a.Rejected):self.change('apply',cid)
        self.assertEqual(self.backend.list,[rule(22)]);self.assertIsNone(self.agent.pending())
        cid,pending=self.apply(r);self.assertEqual(pending['interfaceBindings'],{'eth0':5})
        self.backend.rule_interfaces=lambda:{'eth0':6}
        with self.assertRaises(a.Rejected):self.change('confirm',cid)
        self.assertEqual(self.backend.list,[rule(22)]);self.assertIsNone(self.agent.pending())
        cid,_=self.apply(r);self.change('confirm',cid)
        inv=self.agent.rule_inventory();row=next(x for x in inv['rules'] if x['rule']==r)
        self.backend.rule_interfaces=lambda:{'eth0':7}
        self.assertNotEqual(self.agent.rule_inventory()['snapshot'],inv['snapshot'])
        with self.assertRaises(a.Rejected):
            self.agent.preview('alice',dict(operation='delete',index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
        self.assertIn(r,self.backend.list)
        with mock.patch.object(a.socket,'if_nameindex',return_value=[(1,'lo'),(2,'eth0'),(3,'eth0:0'),(4,'eth0+'),(5,'wf-bridge')]):
            self.assertEqual(a.Backend().rule_interfaces(),{'eth0':2,'wf-bridge':5})
        with mock.patch.object(a.socket,'if_nameindex',side_effect=OSError()):
            self.assertIsNone(a.Backend().rule_interfaces())
        r=dict(rule(),direction='out',interface='eth0',portStart=None,portEnd=None,
               sourcePorts=[[23000,23000]],destinationPorts=[[18080,18080]])
        good='### RULES ###\n### tuple ### allow tcp 18080 0.0.0.0/0 23000 0.0.0.0/0 out_eth0\n-A ufw-user-output -o eth0 -p tcp --dport 18080 --sport 23000 -j ACCEPT\n### END RULES ###\n'
        self.assertTrue(a.dry_run_matches(good,r));self.assertFalse(a.dry_run_matches(good.replace('user-output','user-input'),r))
        with mock.patch.object(a,'run_fixed',side_effect=[good,'Rules updated','']) as run:
            a.Backend().apply('create',r,None,[])
            self.assertEqual(run.call_args_list[-1],mock.call('/usr/sbin/iptables',['-C','ufw-user-output','-o','eth0','-p','tcp','--dport','18080','--sport','23000','-j','ACCEPT'],timeout=5))
    def test_scope_preview_same_observation_and_confirm_unscoped_replacement(self):
        r=dict(rule(),direction='in',interface='eth0')
        answers=iter([{'eth0':2},{'eth0':3}])
        self.backend.rule_interfaces=lambda:next(answers)
        with self.assertRaises(a.Rejected):self.preview(r)
        self.assertEqual(self.backend.list,[rule(22)])
        self.backend.rule_interfaces=lambda:{'eth0':4}
        cid,_=self.apply(r);self.change('confirm',cid)
        inv=self.agent.rule_inventory();row=next(x for x in inv['rules'] if x['rule']==r)
        p=self.agent.preview('alice',dict(operation='update',index=row['position'],rule=rule(18081),snapshot=inv['snapshot'],identity=row['identity']))
        cid=p['changeId'];self.change('apply',cid)
        self.backend.protected_ports=lambda:{22,2222,5443,18081}
        with self.assertRaises(a.Rejected):self.change('confirm',cid)
        self.assertIn(r,self.backend.list);self.assertNotIn(rule(18081),self.backend.list)
        self.assertIsNone(self.agent.pending())
    def test_route_schema_management_and_exact_order(self):
        r=dict(rule(),source='198.18.0.2/32',destination='198.19.0.2/32',
               portStart=None,portEnd=None,sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080]],
               direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
        expected=['route','allow','in','on','eth0','out','on','wf-other','proto','tcp','from','198.18.0.2/32','port','23000:23002','to','198.19.0.2/32','port','18080']
        self.assertEqual(a.Backend.commands('create',r,None),[expected])
        self.assertEqual(a.Backend.commands('insert',r,2),[['route','insert','2',*expected[1:]]])
        self.assertEqual(a.Backend.commands('update',r,2),[['--force','delete','2'],['route','insert','2',*expected[1:]]])
        for bad in (dict(r,inputInterface='eth0+'),dict(r,outputInterface='eth0'),dict(r,inputInterface='lo'),
                    dict(r,outputInterface=None),dict(r,interface='eth0'),dict(r,direction='in'),
                    dict(r,inputInterface='absent'),dict(r,source='0.0.0.0/0'),
                    dict(r,destination='198.18.0.0/24'),dict(r,sourcePorts=[]),dict(r,destinationPorts=[]),
                    dict(r,sourcePorts=[[22,22]]),dict(r,destinationPorts=[[5443,5443]]),dict(r,protocol='any')):
            with self.subTest(bad=bad),self.assertRaises(a.Rejected):self.preview(bad)
        self.assertTrue(a.overlaps(r,dict(r,sourcePorts=[[23002,23003]])))
        self.assertFalse(a.overlaps(r,dict(r,inputInterface='wf-other',outputInterface='eth0')))
        self.assertFalse(a.overlaps(r,dict(rule(),source=r['source'],destination=r['destination'])))
        good='### RULES ###\n### tuple ### route:allow tcp 18080 198.19.0.2/32 23000:23002 198.18.0.2/32 in_eth0!out_wf-other\n-A ufw-user-forward -i eth0 -o wf-other -p tcp -m multiport --dports 18080 -m multiport --sports 23000:23002 -d 198.19.0.2/32 -s 198.18.0.2/32 -j ACCEPT\n### END RULES ###\n'
        self.assertTrue(a.dry_run_matches(good,r));self.assertFalse(a.dry_run_matches(good.replace('user-forward','user-input'),r))
        self.assertFalse(a.dry_run_matches(good.replace('-o wf-other','-o eth0'),r))
        self.assertFalse(a.dry_run_matches(good.replace('in_eth0!out_wf-other','in_eth0'),r))
        with mock.patch.object(a,'run_fixed',side_effect=[good,'Rules updated','']) as run:
            a.Backend().apply('create',r,None,[])
            self.assertEqual(run.call_args_list[-1],mock.call('/usr/sbin/iptables',['-C','ufw-user-forward','-i','eth0','-o','wf-other','-p','tcp','-m','multiport','--dports','18080','-m','multiport','--sports','23000:23002','-d','198.19.0.2/32','-s','198.18.0.2/32','-j','ACCEPT'],timeout=5))
    def test_route_forwarding_state_drift_and_global_guard(self):
        r=dict(rule(),source='198.18.0.2/32',destination='198.19.0.2/32',
               portStart=None,portEnd=None,sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080]],
               direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
        self.backend.forwarding_state=lambda f,name=None:False
        caps=self.agent.rule_inventory()['ruleCapabilities']
        self.assertFalse(caps['routeSelectors']['available'])
        with self.assertRaises(a.Rejected):self.preview(r)
        self.backend.forwarding_state=lambda f,name=None:name!='wf-other'
        with self.assertRaises(a.Rejected):self.preview(r)
        self.backend.forwarding_state=lambda f,name=None:True
        p=self.preview(r);cid=p['changeId'];self.assertEqual(p['routeBindings'],[dict(family=4,inputInterface='eth0',outputInterface='wf-other',forwarding=True,reloadPolicyDigest='a'*64)])
        self.backend.forwarding_state=lambda f,name=None:name is not None
        with self.assertRaises(a.Rejected):self.change('apply',cid)
        self.assertEqual(self.backend.list,[rule(22)]);self.assertIsNone(self.agent.pending())
        self.backend.forwarding_state=lambda f,name=None:True
        cid,pending=self.apply(r);self.assertEqual(pending['routeBindings'],p['routeBindings'])
        self.backend.forwarding_state=lambda f,name=None:name!='eth0'
        with self.assertRaises(a.Rejected):self.change('confirm',cid)
        self.assertEqual(self.backend.list,[rule(22)]);self.assertIsNone(self.agent.pending())
        self.backend.forwarding_state=lambda f,name=None:True
        cid,_=self.apply(r);self.change('confirm',cid)
        inv=self.agent.rule_inventory();row=next(x for x in inv['rules'] if x['rule']==r)
        self.assertEqual((row['direction'],row['inputInterface'],row['outputInterface']),('route','eth0','wf-other'))
        self.backend.forwarding_state=lambda f,name=None:False
        changed=self.agent.rule_inventory();self.assertNotEqual(changed['snapshot'],inv['snapshot'])
        self.assertFalse(next(x for x in changed['rules'] if x['rule']==r)['manageable'])
        with self.assertRaises(a.Rejected):self.agent.preview('alice',dict(operation='delete',index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
        import base64
        snapshot={n:{'data':base64.b64encode(b'### RULES ###\n### tuple ### route:deny tcp 18080 198.19.0.2/32 23000 198.18.0.2/32 in_eth0!out_wf-other\n### END RULES ###\n' if n=='user.rules' else b'### RULES ###\n### END RULES ###\n').decode()} for n in a.FILES}
        self.assertTrue(a.Backend.has_routed_rules(snapshot))
        snapshot['user.rules']['data']=base64.b64encode(b'### RULES ###\n### END RULES ###\n').decode()
        self.assertFalse(a.Backend.has_routed_rules(snapshot))
    def test_route_reload_policy_fail_closed(self):
        default=STOCK_DEFAULTS
        policy=STOCK_POLICY
        digest=a.route_reload_policy(default,policy,STOCK_CONF)['digest']
        self.assertRegex(digest,'^[0-9a-f]{64}$')
        self.assertTrue(a.route_reload_policy(default,policy,STOCK_CONF)['ipv6'])
        for d in (default.replace('IPV6=yes','IPV6=no'),default.replace('DEFAULT_INPUT_POLICY="DROP"',''),
                  default.replace('DEFAULT_OUTPUT_POLICY="ACCEPT"','DEFAULT_OUTPUT_POLICY="BAD"'),
                  default.replace('DEFAULT_FORWARD_POLICY="DROP"','DEFAULT_FORWARD_POLICY="ACCEPT"'),
                  default.replace('DEFAULT_APPLICATION_POLICY="SKIP"','DEFAULT_APPLICATION_POLICY="ACCEPT"'),
                  default.replace('MANAGE_BUILTINS=no','MANAGE_BUILTINS = no'),default+'IPV6=yes\n',default.replace('\n','\r\n')):
            with self.subTest(default=d),self.assertRaises(a.Rejected):a.route_reload_policy(d,policy,STOCK_CONF)
        for conf in (STOCK_CONF.replace('ENABLED=yes','ENABLED=no'),STOCK_CONF.replace('LOGLEVEL=low','LOGLEVEL=high'),
                     STOCK_CONF.replace('LOGLEVEL=low',''),STOCK_CONF+'LOGLEVEL=low\n'):
            with self.subTest(conf=conf),self.assertRaises(a.Rejected):a.route_reload_policy(default,policy,conf)
        self.assertNotEqual(a.route_reload_policy(default,policy,STOCK_CONF+'# comment\n')['digest'],digest)
        # Same active stock keys/values with comments, blanks or equivalent
        # fully dotted keys qualify, but raw policy digest still changes.
        for equivalent in ('\n; harmless whole-line comment\n'+policy,policy.replace('/','.'),policy.replace('=',' \t= ')):
            self.assertNotEqual(a.route_reload_policy(default,equivalent,STOCK_CONF)['digest'],digest)
        for d,p in ((default.replace('no','yes'),policy),(default.replace('/etc/ufw/sysctl.conf','/etc/sysctl.conf'),policy),
                    (default,policy+'net.ipv4.ip_forward=1\n'),(default,policy+'net/ipv6/conf/all/forwarding=1\n'),
                    (default,policy+'net.ipv4.conf.*.forwarding=1\n'),(default+'export IPT_SYSCTL=/etc/sysctl.conf\n',policy),
                    (default,policy+'net/ipv6/conf/all/disable_ipv6=1\n'),(default,policy+'net/ipv4/conf/all/rp_filter=1\n'),
                    (default,policy.replace('net/ipv4/icmp_echo_ignore_all=0','net/ipv4/icmp_echo_ignore_all=1')),
                    (default,policy.replace('net/ipv4/icmp_echo_ignore_all=0','')),
                    (default,policy+'net.ipv4.icmp_echo_ignore_all=0\n'),
                    (default,policy.replace('net/ipv4/icmp_echo_ignore_all=0','-net/ipv4/icmp_echo_ignore_all=0')),
                    (default,policy.replace('net/ipv4/icmp_echo_ignore_all=0','net.ipv4/icmp_echo_ignore_all=0')),
                    (default,policy.replace('net/ipv4/icmp_echo_ignore_all=0','net/ipv4/icmp_echo_ignore_all=0 # ambiguous inline')),
                    (default,policy.replace('net/ipv4/icmp_echo_ignore_all=0','net/ipv4/icmp_echo_ignore_all=0\x00'))):
            with self.subTest(d=d,p=p),self.assertRaises(a.Rejected):a.route_reload_policy(d,p,STOCK_CONF)
        r=dict(rule(),source='198.18.0.2/32',destination='198.19.0.2/32',
               portStart=None,portEnd=None,sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080]],
               direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
        self.backend.route_reload_policy=lambda:None
        self.assertFalse(self.agent.rule_inventory()['ruleCapabilities']['routeSelectors']['available'])
        with self.assertRaises(a.Rejected):self.preview(r)
        self.backend.route_reload_policy=lambda:dict(digest='b'*64,ipv6=True,configuredDefaultPolicy='drop')
        p=self.preview(r)
        self.backend.route_reload_policy=lambda:dict(digest='c'*64,ipv6=True,configuredDefaultPolicy='drop')
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        self.assertEqual(self.backend.list,[rule(22)])
    def test_route_reload_policy_accepts_only_absent_or_exact_inactive_stock_hooks(self):
        # Exercise the actual bounded filesystem reader without root or writes
        # to the executing machine's policy: map fixed paths into a temp tree.
        default=STOCK_DEFAULTS
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp)
            def file(path,content,mode=0o640):
                p=root/path.lstrip('/');p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text(content);p.chmod(mode);return p
            file('/etc/default/ufw',default)
            file('/etc/ufw/sysctl.conf',STOCK_POLICY)
            file('/etc/ufw/ufw.conf',STOCK_CONF)
            for name in ('before.rules','before6.rules','after.rules','after6.rules'):
                file('/usr/share/ufw/iptables/'+name,name)
                file('/etc/ufw/'+name,name)
            before=file('/etc/ufw/before.init','stock-before')
            after=file('/etc/ufw/after.init','stock-after')
            template_before=file('/usr/share/ufw/before.init','stock-before',0o644)
            file('/usr/share/ufw/after.init','stock-after',0o644)
            real_open,real_fstat=os.open,os.fstat
            def temp_open(path,flags,*args,**kwargs):
                return real_open(root/path.lstrip('/'),flags,*args,**kwargs)
            untrusted=False
            def temp_fstat(fd):
                value=real_fstat(fd)
                return SimpleNamespace(st_mode=value.st_mode,st_uid=123 if untrusted else 0,st_size=value.st_size)
            with mock.patch.object(a.os,'open',side_effect=temp_open),mock.patch.object(a.os,'fstat',side_effect=temp_fstat):
                observe=a.Backend().route_reload_policy
                stock=observe();self.assertIsNotNone(stock)
                before.unlink()
                absent=observe();self.assertIsNotNone(absent)
                self.assertNotEqual(stock['digest'],absent['digest'])
                before.write_text('stock-before');before.chmod(0o640)
                self.assertEqual(observe()['digest'],stock['digest'])
                for mode in (0o740,0o641,0o660):
                    before.chmod(mode);self.assertIsNone(observe())
                before.chmod(0o640);before.write_text('custom')
                self.assertIsNone(observe())
                before.write_text('stock-before')
                untrusted=True;self.assertIsNone(observe());untrusted=False
                template_before.chmod(0o744);self.assertIsNone(observe())
                template_before.chmod(0o644)
                before.unlink();before.symlink_to(template_before);self.assertIsNone(observe())
                before.unlink();before.symlink_to(root/'missing');self.assertIsNone(observe())
                before.unlink();os.mkfifo(before,0o640);self.assertIsNone(observe())
                before.unlink();before.write_text('stock-before');before.chmod(0o640)
                after.write_text('custom');self.assertIsNone(observe())
                after.write_text('stock-after');self.assertEqual(observe()['digest'],stock['digest'])
    def test_routed_recovery_refuses_changed_reload_policy_and_retains_journal(self):
        r=dict(rule(),source='198.18.0.2/32',destination='198.19.0.2/32',
               portStart=None,portEnd=None,sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080]],
               direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
        cid,_=self.apply(r)
        self.backend.route_reload_policy=lambda:None
        self.backend.restore_files=mock.Mock()
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaises(a.Rejected):self.change('rollback',cid)
            restore.assert_not_called();self.backend.restore_files.assert_called_once()
            self.assertIsNotNone(self.agent.pending())
        self.backend.route_reload_policy=lambda:dict(digest='a'*64,ipv6=True,configuredDefaultPolicy='drop')
        self.assertTrue(self.agent.recover(force=True))
        self.assertIsNone(self.agent.pending());self.assertEqual(self.backend.list,[rule(22)])
    def test_host_pending_with_route_uses_live_guard_and_retains_durable_preimage_on_drift(self):
        r=dict(rule(),source='198.18.0.2/32',destination='198.19.0.2/32',portStart=None,portEnd=None,
               sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080]],direction='route',interface=None,
               inputInterface='eth0',outputInterface='wf-other')
        cid,_=self.apply(r);self.change('confirm',cid)
        initial=copy.deepcopy(self.backend.list)
        self.backend.live_valid=False
        inv=self.agent.rule_inventory()
        self.assertFalse(inv['ruleCapabilities']['routeSelectors']['liveReloadQualified'])
        self.assertTrue(all(not row['manageable'] for row in inv['rules']))
        with self.assertRaises(a.Rejected):self.preview(rule(18090))
        self.backend.live_valid=True
        p=self.preview(rule(18090));self.backend.live_valid=False
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        self.assertEqual(self.backend.list,initial);self.assertIsNone(self.agent.pending())
        self.backend.live_valid=True
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        self.assertEqual(self.agent.pending()['routeGuard']['chains']['4'],[r])
        self.assertEqual(self.agent.pending()['routeBindings'],[]) # host-only still protected
        self.backend.live_valid=False
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('confirm',cid)
            restore.assert_not_called()
        self.assertEqual(self.backend.restored_files['rules'],initial)
        self.assertIsNotNone(self.agent.pending())
        self.backend.live_valid=True
        self.agent.recover(force=True);self.assertEqual(self.backend.list,initial);self.assertIsNone(self.agent.pending())
        # Changed configured digest also guards host-only pending recovery.
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        self.backend.route_reload_policy=lambda:dict(digest='b'*64,ipv6=True,configuredDefaultPolicy='drop')
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('rollback',cid)
        self.assertIsNotNone(self.agent.pending())
        self.backend.route_reload_policy=lambda:dict(digest='a'*64,ipv6=True,configuredDefaultPolicy='drop')
        self.agent.recover(force=True);self.assertEqual(self.backend.list,initial)
        # Unexpected external live route drift is not overwritten by rollback
        # of a fully observed pending change.
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        self.backend.live_extra=True
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('rollback',cid)
            restore.assert_not_called()
        self.assertIsNotNone(self.agent.pending());self.backend.live_extra=False
        self.agent.recover(force=True);self.assertEqual(self.backend.list,initial)
        # Exact restoration proof is required before clearing a journal.
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        real_restore=self.backend.restore
        def wrong_live(snapshot):
            real_restore(snapshot);self.backend.live_extra=True
        self.backend.restore=wrong_live
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('rollback',cid)
        self.assertIsNotNone(self.agent.pending())
        self.backend.restore=real_restore;self.backend.live_extra=False
        self.agent.recover(force=True);self.assertIsNone(self.agent.pending())
        # Earlier journals with routed preimages lack proof; retain rather than reload.
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        pending=self.agent.pending();pending.pop('routeGuard');self.agent.save(pending)
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('rollback',cid)
            restore.assert_not_called()
        self.assertIsNotNone(self.agent.pending())

    def test_live_only_owned_forward_guard_legacy_preview_apply_and_pending_recovery(self):
        before=copy.deepcopy(self.backend.list)
        self.backend.live_extra=True
        with self.assertRaisesRegex(a.Rejected,'Unverified live UFW user-forward'):self.preview(rule(18090))
        self.backend.live_extra=False
        p=self.preview(rule(18090));self.backend.live_extra=True
        with self.assertRaisesRegex(a.Rejected,'Unverified live UFW user-forward'):self.change('apply',p['changeId'])
        self.assertIsNone(self.agent.pending());self.assertEqual(self.backend.list,before)
        self.backend.live_extra=False
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        self.assertIsNone(self.agent.pending()['routeGuard'])
        self.backend.live_extra=True
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('rollback',cid)
            restore.assert_not_called()
        self.assertEqual(self.backend.restored_files['rules'],before)
        self.assertIsNotNone(self.agent.pending())
        self.backend.live_extra=False
        self.agent.recover(force=True);self.assertEqual(self.backend.list,before);self.assertIsNone(self.agent.pending())
        # Confirm drift must also retain the pending journal, not clear it.
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid);self.backend.live_extra=True
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('confirm',cid)
        self.assertIsNotNone(self.agent.pending());self.backend.live_extra=False
        self.agent.recover(force=True);self.assertIsNone(self.agent.pending())
        # Drift injected during a simulated successful reload must not be
        # silently accepted merely because persisted files were restored.
        p=self.preview(rule(18090));cid=p['changeId'];self.change('apply',cid)
        real_restore=self.backend.restore
        def drift_during_reload(snapshot):
            real_restore(snapshot);self.backend.live_extra=True
        self.backend.restore=drift_during_reload
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.change('rollback',cid)
        self.assertEqual(self.backend.list,before);self.assertIsNotNone(self.agent.pending())
        self.backend.restore=real_restore;self.backend.live_extra=False
        self.agent.recover(force=True);self.assertIsNone(self.agent.pending())

    def test_unqualified_comment_only_drift_is_sticky_until_read_only_live_proof(self):
        initial=copy.deepcopy(self.backend.list)
        cid,_=self.apply(rule(18090))
        external=dict(rule(18091),logMode='none',comment='external')
        self.backend.list.append(external)
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaisesRegex(a.Rejected,'Unexpected annotation drift'):self.change('rollback',cid)
            self.assertTrue(self.agent.pending()['unexpectedAnnotationDrift'])
            self.assertEqual(self.backend.restored_files['rules'],initial)
            # Simulate the external durable metadata being gone after restore
            # while the original mutation's live body still remains.
            self.backend.list.remove(external)
            self.assertFalse(self.backend.has_annotations(self.backend.snapshot()))
            # The old pending afterimage and deadline are valid, but the
            # sticky journal cannot be cleared by confirm instead of recovery.
            self.assertEqual(self.agent.state_fingerprint(self.backend.snapshot(),self.backend.status(),self.agent.disabled_preimage()),self.agent.pending()['afterFingerprint'])
            with self.assertRaisesRegex(a.Rejected,'confirmation refused'):self.change('confirm',cid)
            self.assertTrue(self.agent.pending()['unexpectedAnnotationDrift'])
            with self.assertRaisesRegex(a.Rejected,'Unexpected annotation drift'):self.change('rollback',cid)
            self.assertTrue(self.agent.pending()['unexpectedAnnotationDrift'])
            restore.assert_not_called()
            self.backend.list=copy.deepcopy(initial) # explicit local-console restore
            self.assertTrue(self.agent.recover(force=True))
            self.assertIsNone(self.agent.pending());restore.assert_not_called()

    def test_actual_reload_rechecks_empty_owned_forward_after_command(self):
        backend=a.Backend();snapshot={}
        with mock.patch.object(backend,'snapshot',return_value=snapshot),mock.patch.object(backend,'status',return_value=[]),mock.patch.object(backend,'has_live_routed_rules',side_effect=[False,True]),mock.patch.object(a,'run_fixed',return_value='') as run:
            with self.assertRaises(a.LiveRouteUnverified):backend.reload_restored(snapshot)
            run.assert_called_once_with('/usr/sbin/ufw',['reload'])

    def test_route_availability_needs_two_enabled_eligible_interfaces_per_family(self):
        self.backend.forwarding_state=lambda f,name=None:name in (None,'eth0') or (f==6 and name=='wf-other')
        caps=self.agent.rule_inventory()['ruleCapabilities']['routeSelectors']
        self.assertTrue(caps['available'])
        self.assertEqual([(x['family'],x['available'],[i['name'] for i in x['eligibleInterfaces']]) for x in caps['families']],
                         [(4,False,['eth0']),(6,True,['eth0','wf-other'])])
        self.backend.forwarding_state=lambda f,name=None:name in (None,'eth0')
        caps=self.agent.rule_inventory()['ruleCapabilities']['routeSelectors'];self.assertFalse(caps['available'])
        self.assertTrue(all(not f['available'] for f in caps['families']))

    def test_typed_selector_bounds_protection_and_legacy_normalization(self):
        def typed(src,dst,**kw):
            return dict(rule(),portStart=None,portEnd=None,sourcePorts=src,destinationPorts=dst,**kw)
        value=typed([[23005,23005],[23000,23002]],[[18082,18084],[18080,18080]])
        expected=a.normalized_rule(value,{22,5443})
        self.assertEqual(expected['sourcePorts'],[[23000,23002],[23005,23005]])
        self.assertEqual(a.normalized_rule(typed([],[[18080,18080]]),{22}),rule())
        self.assertEqual(a.Backend.commands('create',expected,None),[['allow','in','proto','tcp','from','0.0.0.0/0','port','23000:23002,23005','to','0.0.0.0/0','port','18080,18082:18084']])
        for bad in (typed([],[]),typed([[23000,23000]],[]),typed([],[[22,22],[18080,18080]]),
                    typed([],[[5430,5450],[18080,18080]]),typed([[True,1]],[[18080,18080]]),
                    typed([[0,1]],[[18080,18080]]),typed([[65535,65536]],[[18080,18080]]),
                    typed([[23000,23002],[23002,23004]],[[18080,18080]]),
                    typed([[100*i+1,100*i+2] for i in range(8)],[[18080,18080]]),
                    dict(value,protocol='any'),dict(value,protocol='gre'),dict(value,portStart=1)):
            with self.subTest(bad=bad),self.assertRaises(a.Rejected):self.preview(bad)
        max_units=[[100*i+1,100*i+2] for i in range(7)]+[[701,701]]
        self.assertEqual(a.normalized_ports(max_units),max_units)
        max_singles=[[10000+i,10000+i] for i in range(15)]
        self.assertEqual(a.normalized_ports(max_singles),max_singles)
        self.assertTrue(a.overlaps(expected,rule(18080)))
        self.assertFalse(a.overlaps(expected,rule(18081)))
        self.assertFalse(a.overlaps(expected,a.normalized_rule(typed([[23003,23004]],[[18080,18080]]),set())))
        self.assertTrue(a.overlaps(expected,a.normalized_rule(typed([[23002,23003]],[[18080,18080]]),set())))
        self.backend.rule_version=lambda:'0.36.2-7'
        with self.assertRaises(a.Rejected):self.preview(value)
    def test_typed_kernel_verification_and_reject_malformed_payload(self):
        r=dict(rule(),portStart=None,portEnd=None,sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080],[18082,18082]])
        backend=a.Backend()
        good='### RULES ###\n### tuple ### allow tcp 18080,18082 0.0.0.0/0 23000:23002 0.0.0.0/0 in\n-A ufw-user-input -p tcp -m multiport --dports 18080,18082 -m multiport --sports 23000:23002 -j ACCEPT\n### END RULES ###\n'
        self.assertTrue(a.dry_run_matches(good,r))
        self.assertFalse(a.dry_run_matches(good.replace('-m multiport --sports 23000:23002 ',''),r))
        with mock.patch.object(a,'run_fixed',side_effect=[good,'Rules updated','']) as run:
            backend.apply('create',r,None,[])
            self.assertEqual(run.call_args_list[-1],mock.call('/usr/sbin/iptables',['-C','ufw-user-input','-p','tcp','-m','multiport','--dports','18080,18082','-m','multiport','--sports','23000:23002','-j','ACCEPT'],timeout=5))
        with mock.patch.object(a,'run_fixed',side_effect=[good,'Rules updated',a.Rejected('kernel mismatch')]):
            with self.assertRaises(a.Rejected):backend.apply('create',r,None,[])
        mismatch=dict(r);mismatch.pop('destinationPorts')
        with self.assertRaises(a.Rejected):self.preview(mismatch)
        bad=dict(r,sourcePorts='23000:23002')
        with self.assertRaises(a.Rejected):self.preview(bad)
    def test_typed_selector_state_legacy_and_dual_rollback(self):
        r=dict(rule(),portStart=None,portEnd=None,sourcePorts=[[23000,23002]],destinationPorts=[[18080,18080],[18082,18082]])
        cid,_=self.apply(rule(18090));self.change('confirm',cid)
        cid,_=self.apply(r);self.change('confirm',cid)
        def row_op(op,target,commit=True):
            inv=self.agent.rule_inventory();row=next(x for x in inv['rules'] if x['rule']==target)
            p=self.agent.preview('alice',dict(operation=op,index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
            cid=p['changeId'];self.change('apply',cid)
            if commit:self.change('confirm',cid)
            return cid
        row_op('rule-disable',rule(18090));old=self.agent.disabled_preimage()
        row_op('rule-disable',r);both=self.agent.disabled_preimage()
        self.assertNotEqual(old,both)
        fresh=a.SafeApply(self.backend,pathlib.Path(self.temp.name),lambda:self.now,lambda:1000+self.now,lambda:self.boot)
        rows=fresh.rule_inventory()['rules']
        self.assertEqual([x['rule'] for x in rows if not x['enabled']],[rule(18090),r])
        cid=row_op('rule-enable',r,False);self.change('rollback',cid)
        self.assertEqual(self.agent.disabled_preimage(),both)
        row_op('rule-discard',r)
        rows=self.agent.rule_inventory()['rules'];self.assertEqual([x['rule'] for x in rows if not x['enabled']],[rule(18090)])
        row_op('rule-enable',rule(18090))
        self.assertIsNone(self.agent.disabled_preimage())
    def test_expanded_dryrun_requires_exact_generated_body_before_mutation(self):
        r=dict(rule(),protocol='any')
        good='### RULES ###\n### tuple ### allow any 18080 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 18080 -j ACCEPT\n-A ufw-user-input -p udp --dport 18080 -j ACCEPT\n### END RULES ###\n'
        bad=good.replace('--dport 18080 ','')
        self.assertTrue(a.dry_run_matches(good,r));self.assertFalse(a.dry_run_matches(bad,r))
        self.assertFalse(a.dry_run_matches(good+good,r))
        backend=a.Backend()
        with mock.patch.object(a,'run_fixed',return_value=bad) as run:
            with self.assertRaises(a.Rejected):backend.validate_syntax('create',r,None,[])
            self.assertEqual(run.call_count,1);self.assertEqual(run.call_args.args[1][0],'--dry-run')
        with mock.patch.object(a,'run_fixed',return_value=bad) as run:
            with self.assertRaises(a.Rejected):backend.apply('create',r,None,[])
            self.assertEqual(run.call_count,1);self.assertEqual(run.call_args.args[1][0],'--dry-run')
        with mock.patch.object(a,'run_fixed',side_effect=[good,'Rules updated']) as run:
            backend.apply('create',r,None,[])
            self.assertEqual(run.call_count,2);self.assertEqual(run.call_args_list[0].args[1][0],'--dry-run')
            self.assertEqual(run.call_args_list[1].args[1][0],'allow')
        with self.assertRaises(a.Rejected):a.Backend.commands('create',dict(rule(),protocol='any',portStart=None,portEnd=None),None)

    def test_expanded_version_rechecked_and_unknown_overlap_fail_closed(self):
        r=dict(rule(),protocol='gre',portStart=None,portEnd=None)
        with mock.patch.object(self.backend,'rule_version',return_value='0.36.2-7'):
            with self.assertRaises(a.Rejected):self.preview(r)
        plan=self.preview(r)
        with mock.patch.object(self.backend,'rule_version',return_value=None):
            with self.assertRaises(a.Rejected):self.change('apply',plan['changeId'])
        self.assertEqual(self.backend.list,[rule(22)])
        cid,_=self.apply(r);self.change('confirm',cid)
        with mock.patch.object(self.backend,'rule_version',return_value='0.36.2-7'):
            row=self.agent.rule_inventory()['rules'][-1]
            self.assertFalse(row['manageable']);self.assertFalse(self.agent.rule_inventory()['ruleCapabilities']['expandedAvailable'])
        # Unverified same-family row may overlap a newly supported protocol.
        orig=self.backend.entries
        with mock.patch.object(self.backend,'entries',side_effect=lambda snap,lines:[(4,None,['unknown',[]])]+orig(snap,lines)[1:]):
            with self.assertRaises(a.Rejected):self.preview(dict(rule(),protocol='esp',portStart=None,portEnd=None))
    def test_jammy_exact_version_vrrp_fails_closed_before_mutation(self):
        r=dict(rule(),protocol='vrrp',portStart=None,portEnd=None)
        # A concrete Jammy capability can manage otherwise identical GRE,
        # never the Noble-only VRRP protocol. Unknown/base versions stay closed.
        with mock.patch.object(self.backend,'rule_version',return_value=a.JAMMY_UFW_VERSION):
            with self.assertRaises(a.Rejected):self.preview(r)
            self.preview(dict(r,protocol='gre'))
        plan=self.preview(r)
        with mock.patch.object(self.backend,'rule_version',return_value=a.JAMMY_UFW_VERSION):
            with self.assertRaises(a.Rejected):self.change('apply',plan['changeId'])
        self.assertEqual(self.backend.list,[rule(22)]);self.assertFalse(self.agent.pending())
        cid,_=self.apply(r);self.change('confirm',cid)
        with mock.patch.object(self.backend,'rule_version',return_value=a.JAMMY_UFW_VERSION):
            table=self.agent.rule_inventory();row=next(x for x in table['rules'] if x['rule']==r)
            self.assertFalse(row['manageable'])
            for operation,replacement in (('update',dict(r,action='deny')),('delete',None),('rule-disable',None)):
                with self.assertRaises(a.Rejected):self.agent.preview('alice',dict(operation=operation,index=row['position'],rule=replacement,snapshot=table['snapshot'],identity=row['identity']))
        original=a.Backend()
        with mock.patch.object(original,'rule_version',return_value=a.JAMMY_UFW_VERSION),mock.patch.object(a,'run_fixed',side_effect=AssertionError('must not mutate UFW')):
            with self.assertRaises(a.Rejected):original.apply('create',r,None,[])
            with self.assertRaises(a.Rejected):original.apply('update',r,1,[])
        self.assertIn(r,self.backend.list);self.assertFalse(self.agent.pending())

    def test_portless_lifecycle_and_overlap(self):
        r=dict(rule(),protocol='gre',portStart=None,portEnd=None)
        cid,_=self.apply(r);self.change('confirm',cid)
        row=next(x for x in self.agent.rule_inventory()['rules'] if x['rule']==r)
        self.assertFalse(row['protected']);self.assertIsNone(row['destinationPort'])
        p=self.agent.preview('alice',dict(operation='rule-disable',index=row['position'],rule=None,snapshot=self.agent.rule_inventory()['snapshot'],identity=row['identity']))
        self.change('apply',p['changeId']);self.change('confirm',p['changeId'])
        table=self.agent.rule_inventory();disabled=next(x for x in table['rules'] if x['rule']==r)
        self.assertFalse(disabled['enabled']);self.assertIsNone(disabled['position'])
        p=self.agent.preview('alice',dict(operation='rule-enable',index=None,rule=None,snapshot=table['snapshot'],identity=disabled['identity']))
        self.change('apply',p['changeId']);self.change('rollback',p['changeId'])
        self.assertFalse(next(x for x in self.agent.rule_inventory()['rules'] if x['rule']==r)['enabled'])
        self.assertTrue(a.overlaps(dict(rule(),protocol='any'),dict(rule(),protocol='udp')))
        self.assertFalse(a.overlaps(dict(rule(),protocol='any'),r))
        self.assertTrue(a.overlaps(dict(rule(),protocol='any',portStart=None,portEnd=None),r))

    def test_row_snapshot_and_identity_required(self):
        self.backend.list.append(rule())
        initial=self.agent.rule_inventory()
        row=initial['rules'][1]
        self.assertEqual(row['rule'],rule());self.assertTrue(row['manageable']);self.assertFalse(row['protected'])
        self.assertTrue(initial['rules'][0]['protected']);self.assertTrue(initial['toggleSupported'])
        change=dict(operation='delete',index=2,rule=None,snapshot=initial['snapshot'],identity=row['identity'])
        for bad in (dict(operation='delete',index=2,rule=None),dict(change,identity='0'*64),dict(change,index=1)):
            with self.assertRaises(a.Rejected):self.agent.preview('alice',bad)
        self.backend.list.append(rule(18081))
        with self.assertRaises(a.Rejected):self.agent.preview('alice',change)
        current=self.agent.rule_inventory()
        change.update(snapshot=current['snapshot'],identity=current['rules'][1]['identity'])
        plan=self.agent.preview('alice',change)
        self.backend.list.append(rule(18082))
        with self.assertRaises(a.Rejected):self.agent.apply('alice',plan['changeId'])
        self.assertEqual(len(self.backend.list),4)

    def rule_toggle_preview(self,op,port,family=4):
        inv=self.agent.rule_inventory()
        row=next(r for r in inv['rules'] if r['rule'] and r['rule']['portStart']==port and r['rule']['family']==family and r['enabled']==(op=='rule-disable'))
        return self.agent.preview('alice',dict(operation=op,index=row['position'],rule=None,snapshot=inv['snapshot'],identity=row['identity']))
    def toggle(self,op,port,family=4,confirm=True):
        p=self.rule_toggle_preview(op,port,family);cid=p['changeId'];self.change('apply',cid)
        if confirm:self.change('confirm',cid)
        return cid
    def test_individual_disable_enable_order_and_other_mutations(self):
        self.backend.list += [rule(18080),rule(18081),rule(18082),rule(18080,6),rule(18081,6)]
        original=copy.deepcopy(self.backend.list)
        self.toggle('rule-disable',18081);self.toggle('rule-disable',18080,6)
        self.assertEqual(self.backend.list,[original[i] for i in [0,1,3,5]])
        data=self.agent.rule_inventory()
        self.assertEqual([r['logicalPosition'] for r in data['rules']],list(range(1,7)))
        self.assertEqual([r['enabled'] for r in data['rules']],[True,True,False,True,False,True])
        self.assertEqual(self.agent.disabled_path.stat().st_mode&0o777,0o600)
        # Create appends within family, including its disabled desired rules.
        cid,_=self.apply(rule(18090));self.change('confirm',cid)
        self.toggle('rule-enable',18080,6);self.toggle('rule-enable',18081)
        self.assertEqual(self.backend.list,original[:4]+[rule(18090)]+original[4:])
        self.assertFalse(self.agent.disabled_path.exists())
    def test_disable_rollback_enable_timeout_restart_and_discard(self):
        self.backend.list += [rule()]
        before=self.backend.snapshot()
        cid=self.toggle('rule-disable',18080,confirm=False)
        self.assertEqual(self.backend.list,[rule(22)]);self.assertTrue(self.agent.disabled_path.exists())
        self.change('rollback',cid);self.assertEqual(self.backend.snapshot(),before);self.assertFalse(self.agent.disabled_path.exists())
        self.toggle('rule-disable',18080);raw=self.agent.disabled_preimage()
        restarted=a.SafeApply(self.backend,pathlib.Path(self.temp.name),lambda:self.now,lambda:1000+self.now,lambda:self.boot)
        self.assertFalse(restarted.recover());self.assertEqual(restarted.disabled_preimage(),raw)
        self.assertFalse(restarted.rule_inventory()['rules'][-1]['enabled'])
        cid=self.toggle('rule-enable',18080,confirm=False)
        self.assertFalse(self.agent.disabled_path.exists())
        self.now+=91;self.assertTrue(restarted.recover());self.assertEqual(restarted.disabled_preimage(),raw)
        self.assertEqual(self.backend.list,[rule(22)])
        cid=self.toggle('rule-enable',18080,confirm=False);self.boot='boot-b'
        self.assertTrue(restarted.recover());self.assertEqual(restarted.disabled_preimage(),raw)
        self.toggle('rule-discard',18080);self.assertFalse(self.agent.disabled_path.exists())
        self.assertEqual(self.backend.list,[rule(22)])
    def test_disable_reject_protected_overlap_stale_and_state_drift(self):
        self.backend.list += [rule()]
        with self.assertRaises(a.Rejected):self.rule_toggle_preview('rule-disable',22)
        p=self.rule_toggle_preview('rule-disable',18080)
        self.backend.list.append(rule(18081))
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        self.toggle('rule-disable',18080)
        with self.assertRaises(a.Rejected):self.preview(None,'disable')
        cid,_=self.apply(rule());self.change('confirm',cid)
        with self.assertRaises(a.Rejected):self.rule_toggle_preview('rule-enable',18080)
        self.backend.list.append(rule(18082));raw=self.agent.disabled_preimage()
        with self.assertRaises(a.Rejected):self.agent.rule_inventory()
        with self.assertRaises(a.Rejected):self.preview(rule(18090))
        self.assertEqual(self.agent.disabled_preimage(),raw)
    def test_crash_between_ufw_and_state_write_dual_recovery(self):
        self.backend.list += [rule()]
        before=self.backend.snapshot()
        p=self.rule_toggle_preview('rule-disable',18080)
        with mock.patch.object(self.agent,'save_disabled',side_effect=OSError('simulated state write failure')):
            with self.assertRaises(OSError):self.change('apply',p['changeId'])
        self.assertEqual(self.backend.snapshot(),before);self.assertFalse(self.agent.disabled_path.exists());self.assertFalse(self.agent.journal.exists())
        self.toggle('rule-disable',18080);raw=self.agent.disabled_preimage()
        p=self.rule_toggle_preview('rule-enable',18080)
        with mock.patch.object(self.agent,'save_disabled',side_effect=OSError('simulated state removal failure')):
            with self.assertRaises(OSError):self.change('apply',p['changeId'])
        self.assertEqual(self.agent.disabled_preimage(),raw);self.assertEqual(self.backend.list,[rule(22)])
    def test_abrupt_process_death_before_and_after_disabled_commit(self):
        class SimulatedDeath(BaseException):pass
        for operation in ('rule-disable','rule-enable','rule-discard'):
            for stage in ('before-state-write','after-state-write'):
                with self.subTest(operation=operation,stage=stage):
                    self.backend.list=[rule(22),rule()]
                    self.agent.restore_disabled(None);self.agent.plans.clear()
                    if operation!='rule-disable':self.toggle('rule-disable',18080)
                    before=self.backend.snapshot();raw=self.agent.disabled_preimage()
                    p=self.rule_toggle_preview(operation,18080)
                    if stage=='before-state-write':
                        patch=mock.patch.object(self.agent,'save_disabled',side_effect=SimulatedDeath())
                    else:
                        real_save=self.agent.save
                        def save_then_die(pending):
                            if pending.get('afterFingerprint'):raise SimulatedDeath()
                            return real_save(pending)
                        patch=mock.patch.object(self.agent,'save',side_effect=save_then_die)
                    with patch, self.assertRaises(SimulatedDeath):
                        self.change('apply',p['changeId'])
                    self.assertTrue(self.agent.journal.exists())
                    pending=self.agent.pending()
                    self.assertEqual(pending['snapshot'],before);self.assertEqual(pending['disabledBefore'],raw)
                    self.assertIsNone(pending['after'])
                    fresh=a.SafeApply(self.backend,pathlib.Path(self.temp.name),lambda:self.now,lambda:1000+self.now,lambda:self.boot)
                    self.assertTrue(fresh.recover(force=True))
                    self.assertEqual(self.backend.snapshot(),before);self.assertEqual(fresh.disabled_preimage(),raw)
                    self.assertFalse(fresh.journal.exists())
        self.agent.restore_disabled(None)
    def test_pending_lifecycle_review_survives_reload_and_discard_has_visible_target(self):
        self.backend.list += [rule()]
        cid=self.toggle('rule-disable',18080,confirm=False)
        status=self.agent.public_pending(self.agent.pending())
        self.assertEqual(status['operation'],'rule-disable');self.assertEqual(status['selectedRule'],rule())
        self.assertEqual(status['desiredTransition'],{'before':'active','after':'disabled'})
        self.assertNotIn('disabledBefore',status);self.assertNotIn('snapshot',status)
        self.change('confirm',cid)
        cid=self.toggle('rule-discard',18080,confirm=False)
        fresh=a.SafeApply(self.backend,pathlib.Path(self.temp.name),lambda:self.now,lambda:1000+self.now,lambda:self.boot)
        status=fresh.public_pending(fresh.pending())
        self.assertEqual(status['before'],status['after'])
        self.assertEqual(status['operation'],'rule-discard');self.assertEqual(status['selectedRule'],rule())
        self.assertEqual(status['logicalPosition'],2);self.assertEqual(status['desiredTransition'],{'before':'disabled','after':'absent'})
        fresh.confirm('alice',cid);self.assertFalse(fresh.disabled_path.exists())
    def test_dual_restore_failure_keeps_journal_until_both_verify(self):
        self.backend.list += [rule()];before=self.backend.snapshot()
        self.toggle('rule-disable',18080,confirm=False)
        with mock.patch.object(self.agent,'restore_disabled',side_effect=OSError('simulated restore disk error')):
            with self.assertRaises(OSError):self.agent.recover(force=True)
        self.assertEqual(self.backend.snapshot(),before);self.assertTrue(self.agent.disabled_path.exists());self.assertTrue(self.agent.journal.exists())
        self.assertTrue(self.agent.recover(force=True));self.assertFalse(self.agent.disabled_path.exists());self.assertFalse(self.agent.journal.exists())

    def test_confirmation_detects_desired_state_drift_and_restore(self):
        self.backend.list += [rule()];before=self.backend.snapshot()
        cid=self.toggle('rule-disable',18080,confirm=False)
        a.write_atomic(self.agent.disabled_path,b'{}')
        with self.assertRaises(a.Rejected):self.change('confirm',cid)
        self.assertEqual(self.backend.snapshot(),before);self.assertFalse(self.agent.disabled_path.exists())
    def test_disabled_file_untrusted_mode_symlink_fifo(self):
        path=self.agent.disabled_path
        path.write_text('{}');path.chmod(0o644)
        with self.assertRaises(a.Rejected):self.agent.disabled_preimage()
        path.unlink();path.symlink_to('/dev/null')
        with self.assertRaises(a.Rejected):self.agent.disabled_preimage()
        path.unlink();os.mkfifo(path,0o600)
        with self.assertRaises(a.Rejected):self.agent.disabled_preimage()
        path.unlink()

    def test_create_confirm_and_delete(self):
        cid,p=self.apply();self.assertTrue(p['pending']);self.assertEqual(len(self.backend.list),2)
        self.assertEqual(p['protectedPorts'],[22,2222,5443]);self.assertEqual(self.agent.public_pending(self.agent.pending())['protectedPorts'],[22,2222,5443])
        self.assertFalse(self.change('confirm',cid)['pending']);self.assertFalse(self.agent.journal.exists())
        p=self.preview(None,'delete',2);self.change('apply',p['changeId']);self.change('confirm',p['changeId'])
        self.assertEqual(self.backend.list,[rule(22)])
    def test_update_and_durable_automatic_rollback(self):
        self.backend.list.append(rule());p=self.preview(rule(18081),'update',2)
        self.change('apply',p['changeId']);self.assertEqual(self.backend.list[-1],rule(18081))
        self.now+=91
        other=a.SafeApply(self.backend,pathlib.Path(self.temp.name),lambda:self.now,lambda:1000+self.now,lambda:self.boot)
        with other.lock():self.assertTrue(other.recover())
        self.assertEqual(self.backend.list[-1],rule());self.assertFalse(other.journal.exists())
    def test_reboot_rollback(self):
        self.apply();self.boot='boot-b';self.assertTrue(self.agent.recover());self.assertEqual(len(self.backend.list),1)
    def test_restore_failure_retains_journal(self):
        self.apply();self.now+=91;self.backend.restore_failure=True
        with self.assertRaises(a.Rejected):self.agent.recover()
        self.assertTrue(self.agent.journal.exists());self.backend.restore_failure=False
        self.assertTrue(self.agent.recover());self.assertFalse(self.agent.journal.exists())
    def test_expires_and_actor_binding(self):
        p=self.preview(rule());self.now+=121
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        p=self.preview(rule())
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'],'bob')
        cid,_=self.apply()
        with self.assertRaises(a.Rejected):self.change('confirm',cid,'bob')
        self.change('rollback',cid,'bob');self.assertEqual(len(self.backend.list),1)
    def test_one_pending_and_stale_preview(self):
        p=self.preview(rule());q=self.preview(rule(18081));self.change('apply',p['changeId'])
        with self.assertRaises(a.Rejected):self.change('apply',q['changeId'])
        self.change('confirm',p['changeId'])
        with self.assertRaises(a.Rejected):self.change('apply',q['changeId'])
        self.assertEqual(len(self.backend.list),2)
    def test_partial_apply_failure_rollback(self):
        p=self.preview(rule());self.backend.failure=True
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        self.assertEqual(self.backend.list,[rule(22)]);self.assertFalse(self.agent.journal.exists())
    def test_unexpected_postimage_restored(self):
        p=self.preview(rule());self.backend.drift=True
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        self.assertEqual(len(self.backend.list),1)
    def test_confirm_detects_drift(self):
        cid,_=self.apply();self.backend.list.append(rule(7777))
        with self.assertRaises(a.Rejected):self.change('confirm',cid)
        self.assertEqual(len(self.backend.list),1)
    def test_protected_ports_and_conflicts(self):
        for port in (22,2222,5443):
            with self.assertRaises(a.Rejected):self.preview(rule(port))
        with self.assertRaises(a.Rejected):self.preview(None,'delete',1)
        with self.assertRaises(a.Rejected):self.preview(rule(18080),'update',1)
        self.backend.list.append(rule())
        with self.assertRaises(a.Rejected):self.preview(rule(action='deny'))
    def test_strict_validation_and_ipv6(self):
        for field,value in [('family',True),('protocol','tcp;sh'),('source','1.2.3.4;echo'),('destination','::1'),('portStart',True),('portEnd',99999),('action','delete')]:
            with self.subTest(field=field),self.assertRaises(a.Rejected):self.preview(dict(rule(),**{field:value}))
        with self.assertRaises(a.Rejected):self.preview(dict(rule(),unknown='any'))
        cid,_=self.apply(rule(18080,6));self.change('confirm',cid);self.assertEqual(self.backend.list[-1],rule(18080,6))
    def test_ufw_argv_exactly_scoped(self):
        self.assertEqual(a.Backend.commands('create',rule(),None),[['allow','in','proto','tcp','from','0.0.0.0/0','to','0.0.0.0/0','port','18080']])
        self.assertEqual(a.Backend.commands('delete',None,2),[['--force','delete','2']])
        self.assertEqual(a.Backend.commands('update',rule(18081),2),[['--force','delete','2'],['insert','2','allow','in','proto','tcp','from','0.0.0.0/0','to','0.0.0.0/0','port','18081']])
    def test_replace_tail_uses_family_append(self):
        lines=['[ 1] 22/tcp   ALLOW IN   Anywhere','[ 2] 18080/tcp   ALLOW IN   Anywhere','[ 3] 22/tcp (v6)   ALLOW IN   Anywhere (v6)']
        self.assertTrue(a.Backend.append_replacement('update',rule(18081),2,lines))
        self.assertFalse(a.Backend.append_replacement('update',rule(18081),1,lines))
        self.assertEqual(a.Backend.commands('update',rule(18081),2,True),[['--force','delete','2'],['allow','in','proto','tcp','from','0.0.0.0/0','to','0.0.0.0/0','port','18081']])
    def test_parser(self):
        self.assertEqual(a.parse_rule('[ 2] 192.0.2.10 8000:8002/tcp   ALLOW IN   198.51.100.0/24'),dict(rule(8000),destination='192.0.2.10/32',source='198.51.100.0/24',portEnd=8002))
        self.assertIsNone(a.parse_rule('[ 1] OpenSSH    ALLOW IN   Anywhere'))
        self.assertIsNone(a.parse_rule('[ 1] 445/tcp    ALLOW IN   Anywhere # comment'))
        self.assertEqual(a.parse_rule('[ 1] 18080/tcp (v6)   ALLOW IN   Anywhere (v6)'),rule(18080,6))
        self.assertEqual(a.parse_rule('[ 1] 2001:db8::1 18080/tcp   ALLOW IN   2001:db8::2'),dict(rule(18080,6),destination='2001:db8::1/128',source='2001:db8::2/128'))
        self.assertEqual(a.parse_rule('[ 1] 2001:db8:aa:bb:cc:dd:ee:ff 18080/tcp ALLOW IN   2001:db8::2'),dict(rule(18080,6),destination='2001:db8:aa:bb:cc:dd:ee:ff/128',source='2001:db8::2/128'))
    def test_actual_local_role_and_shadow_boundary(self):
        root=pathlib.Path(self.temp.name);passwd=root/'passwd';group=root/'group';shadow=root/'shadow';today=int(time.time()//86400)
        passwd.write_text('alice:x:1001:1001::/home/alice:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\nroot:x:0:0::/root:/bin/bash\n')
        group.write_text('wallforge-admin:x:1988:alice\n')
        shadow.write_text(f'alice:$6$fixture:{today}:0:99999:7:::\nbob:$6$fixture:{today}:0:99999:7:::\n')
        a.authorize_actor('alice',passwd,group,shadow)
        for user in ('bob','root','missing','bad;argument'):
            with self.assertRaises(a.Rejected):a.authorize_actor(user,passwd,group,shadow)
        shadow.write_text(f'alice:!$6$fixture:{today}:0:99999:7:::\n')
        with self.assertRaises(a.Rejected):a.authorize_actor('alice',passwd,group,shadow)
        shadow.write_text(f'alice:$6$fixture:{today}:0:99999:7::{today}:\n')
        with self.assertRaises(a.Rejected):a.authorize_actor('alice',passwd,group,shadow)
        shadow.write_text(f'alice:$6$fixture:{today-10}:0:2:7:::\n')
        with self.assertRaises(a.Rejected):a.authorize_actor('alice',passwd,group,shadow)
    def test_persistent_history_and_storage_denial(self):
        cid,_=self.apply();self.change('confirm',cid)
        path=pathlib.Path(self.temp.name)/'audit.ndjson'
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        history=self.agent.dispatch('alice',{'op':'history','actor':'alice'})['events']
        self.assertTrue(any(x['changeId']==cid and x['event']=='confirmed' for x in history))
        self.assertTrue(all(set(x)=={'whenUtc','event','actor','changeId'} for x in history))
        old=list(self.backend.list);path.unlink();path.symlink_to(pathlib.Path(self.temp.name)/'unexpected')
        p=self.preview(rule(18081))
        with self.assertRaises(a.Rejected):self.change('apply',p['changeId'])
        self.assertEqual(self.backend.list,old)
    def test_bounded_audit_rotation(self):
        old=a.MAX_AUDIT_BYTES;a.MAX_AUDIT_BYTES=512
        try:
            for i in range(20):a.persist_audit(pathlib.Path(self.temp.name),{'when':i,'event':'test','actor':'alice','changeId':str(i)})
            root=pathlib.Path(self.temp.name);self.assertLessEqual((root/'audit.ndjson').stat().st_size,512)
            self.assertLessEqual((root/'audit.previous.ndjson').stat().st_size,512)
            self.assertEqual(a.audit_history(root)['events'][0]['changeId'],'19')
        finally:a.MAX_AUDIT_BYTES=old
    def test_json_duplicate_keys(self):
        with self.assertRaises(a.Rejected):a.strict_json('{"op":"apply","op":"confirm"}')
    def test_lock_and_atomic_snapshot(self):
        cid,_=self.apply();self.assertEqual(self.agent.journal.stat().st_mode&0o777,0o600)
        self.assertEqual(self.agent.pending()['changeId'],cid)

class DockerBootIdentityTests(unittest.TestCase):
    def test_self_namespace_requires_no_pid1_ptrace_and_restart_changes_identity(self):
        def read(p):
            if str(p)=='/proc/sys/kernel/random/boot_id': return 'kernel-boot'
            if str(p)=='/proc/1/stat': return '1 (systemd) S '+' '.join(['0']*18+[str(start[0])])
            raise AssertionError(str(p))
        start=[123]
        with mock.patch.object(a.pathlib.Path,'read_text',autospec=True,side_effect=read), mock.patch.object(a.os,'stat',return_value=SimpleNamespace(st_ino=456)) as stat_call:
            baseline=a.docker_boot_id()
            self.assertEqual(baseline,'kernel-boot:123:456')
            self.assertEqual(a.docker_boot_id(),baseline)
            stat_call.assert_called_with('/proc/self/ns/net')
            start[0]=789
            self.assertNotEqual(a.docker_boot_id(),baseline)

if __name__=='__main__':unittest.main()
