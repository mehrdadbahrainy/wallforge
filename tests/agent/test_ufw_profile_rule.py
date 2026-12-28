"""A2 typed application rules and exact live/rollback safeguards."""
import base64
import copy
import pathlib
import tempfile
import unittest
from unittest import mock

from test_safe_apply import a, Backend, rule


def prof(family=4,action='allow',port=18080):
    return dict(family=family,action=action,protocol='tcp',
                source='198.18.0.2/32' if family==4 else '2001:db8:31::2/128',
                destination='198.18.0.1/32' if family==4 else '2001:db8:31::1/128',
                portStart=port,portEnd=port,applicationProfile='WF A2 Probe TCP',
                profileDefinitionSha256='a'*64,profileSourceSha256='b'*64)


def context(r=None,digest='c'*64):
    r=r or prof()
    return dict(catalogSha256=digest,profiles={r['applicationProfile']:{k:r[k] for k in (*a.PROFILE_RULE_FIELDS,'protocol','portStart','portEnd')}})


def snapshot(v4,v6=()):
    return {name:dict(data=base64.b64encode(('### RULES ###\n'+'\n'.join(lines)+'\n### END RULES ###\n').encode()).decode(),mode=0o600,gid=0)
            for name,lines in (('user.rules',v4),('user6.rules',v6))}


class ProfileFormatTests(unittest.TestCase):
    def test_strict_single_port_profile_schema_and_fixed_argv(self):
        r=prof()
        self.assertEqual(a.normalized_rule(r,{22,5443}),r)
        self.assertTrue(a.profile_binding_matches(r,context()))
        self.assertFalse(a.profile_binding_matches(dict(r,profileDefinitionSha256='d'*64),context()))
        self.assertEqual(a.Backend.commands('create',r,None),[['allow','in','from',r['source'],'to',r['destination'],'app',r['applicationProfile']]])
        self.assertEqual(a.Backend.commands('update',dict(r,action='deny'),2),[['--force','delete','2'],['insert','2','deny','in','from',r['source'],'to',r['destination'],'app',r['applicationProfile']]])
        for bad in (dict(r,applicationProfile='all'),dict(r,applicationProfile='x;id'),dict(r,applicationProfile='x\\n-app'),
                    dict(r,profileDefinitionSha256='A'*64),dict(r,profileSourceSha256='bad'),dict(r,portEnd=18082),
                    dict(r,protocol='any'),dict(r,source='0.0.0.0/0'),dict(r,destination='0.0.0.0/0'),
                    dict(r,direction='out',interface=None),dict(r,direction='in',interface='eth0'),
                    dict(r,sourcePorts=[[23000,23000]],destinationPorts=[[18080,18080]],portStart=None,portEnd=None),
                    prof(port=22)):
            with self.assertRaises(a.Rejected):a.normalized_rule(bad,{22,5443})
        bad=copy.deepcopy(r);del bad['profileSourceSha256']
        with self.assertRaises(a.Rejected):a.normalized_rule(bad,set())

    def test_exact_native_tuple_projection_kernel_and_group_refusal(self):
        r=prof();entry='allow tcp 18080 198.18.0.1 any 198.18.0.2 WF%20A2%20Probe%20TCP - in'
        body="-A ufw-user-input -p tcp -d 198.18.0.1 --dport 18080 -s 198.18.0.2 -j ACCEPT -m comment --comment 'dapp_WF%20A2%20Probe%20TCP'"
        display='[ 1] 198.18.0.1 WF A2 Probe TCP ALLOW IN    198.18.0.2'
        snap=snapshot(['### tuple ### '+entry,body])
        bindings=context()['profiles']
        self.assertEqual(a.tuple_candidate(4,entry,[body],bindings),r)
        self.assertIsNone(a.tuple_candidate(4,entry,[body]))
        self.assertTrue(a.projection_matches(display,r))
        self.assertFalse(a.projection_matches(display.replace('ALLOW','DENY'),r))
        self.assertFalse(a.projection_matches(display+' # external',r))
        self.assertTrue(a.dry_run_matches('### RULES ###\n### tuple ### '+entry+'\n'+body+'\n### END RULES ###\n',r))
        for bad in (entry.replace('18080','18081'),entry.replace(' - in',' WF%20Source in'),entry.replace(' - in',' - out'),entry.replace('allow ','allow_log ')):
            self.assertIsNone(a.tuple_candidate(4,bad,[body],bindings))
        for bad in (body.replace("'dapp_","dapp_").replace("'",''),body.replace('18080','18081'),body+' -m conntrack --ctstate NEW'):
            self.assertIsNone(a.tuple_candidate(4,entry,[bad],bindings))
        self.assertTrue(a.Backend.has_profiles(snap))
        self.assertEqual(a.tuple_rows(snap,[display],bindings)[0][1],r)
        group=snapshot(['### tuple ### '+entry,body,'### tuple ### '+entry,body])
        self.assertEqual(a.tuple_rows(group,[display],bindings),[(None,None,None)])
        actual = r'''-A ufw-user-input -s 198.18.0.2/32 -d 198.18.0.1/32 -p tcp -m tcp --dport 18080 -m comment --comment "\'dapp_WF%20A2%20Probe%20TCP\'" -j ACCEPT'''
        names=['ufw-user-input','ufw-user-output','ufw-user-logging-input','ufw-user-logging-output','ufw-user-logging-forward']
        output='\n'.join(['-N '+name for name in names]+[actual])
        rows=a.tuple_rows(snap,[display],bindings)
        chains=a.profile_host_snapshot(4,output,rows,snap)
        self.assertEqual(chains['ufw-user-input'],[actual])
        self.assertTrue(a.has_live_owned_profile_entries(output))
        for drift in (output.replace('18080','18081'),output.replace("\\'dapp_","dapp_").replace("\\'",''),
                      output+'\n-A ufw-user-input -p tcp --dport 18399 -j ACCEPT',
                      output+'\n-A ufw-user-logging-input -j RETURN'):
            with self.assertRaises(a.Rejected):a.profile_host_snapshot(4,drift,rows,snap)
        self.assertTrue(a.Backend.has_profiles(snapshot(['-A ufw-user-output -m comment --comment opaque -j ACCEPT'])))
        self.assertTrue(a.overlaps(r,dict(r,action='deny')))

    def test_catalogue_singleton_binding_only(self):
        r=prof();safe=dict(name=r['applicationProfile'],available=True,definitionSha256=r['profileDefinitionSha256'],
                          sourceSha256=r['profileSourceSha256'],numericExpansion=[dict(protocol='tcp',ports=[[18080,18080]],implicitProtocol=False)])
        rows=[safe,dict(safe,name='WF Range',numericExpansion=[dict(protocol='tcp',ports=[[18080,18082]],implicitProtocol=False)]),
              dict(safe,name='WF Group',numericExpansion=[dict(protocol='tcp',ports=[[18080,18080]],implicitProtocol=False),dict(protocol='udp',ports=[[18081,18081]],implicitProtocol=False)]),
              dict(safe,name='WF Implicit',numericExpansion=[dict(protocol='tcp',ports=[[18080,18080]],implicitProtocol=True)]),
              dict(safe,name='WF Protected',available=False)]
        b=a.profile_rule_bindings(dict(available=True,catalogSha256='c'*64,items=rows))
        self.assertEqual(b,context(r))
        self.assertIsNone(a.profile_rule_bindings(dict(available=False,catalogSha256=None,items=rows)))


class ProfileBackend(Backend):
    """Simulated images only, not a substitute for real native packet/chain proof."""
    def __init__(self):
        super().__init__()
        self.ctx=context()
        self.reloads=0
        self.live_profile_extra=False
        self.live_annotation_extra=False
    def profile_context(self):return copy.deepcopy(self.ctx)
    def verify_protocol(self,r):
        super().verify_protocol(r)
        if a.profile_rule(r):a.require(a.profile_binding_matches(r,self.profile_context()),'Application profile definition changed.')
    def host_image(self):
        return {str(f):[copy.deepcopy(r) for r in self.list if r['family']==f and not a.route_rule(r)] for f in (4,6)}
    def route_guard(self,snapshot,lines,host=False,profile=False):
        a.require(not (host and profile),'Mixed guards.')
        result=super().route_guard(snapshot,lines)
        if host:
            a.require(not self.has_profiles(snapshot) and not self.has_live_profiles(),'Mixed app/annotation.')
            a.require(self.list==snapshot['rules'] and not self.live_annotation_extra,'Simulated annotation host preimage differs.')
            result['hostChains']=self.host_image()
        if profile:
            a.require(not self.has_annotations(snapshot) and not self.has_live_annotations() and not self.has_routed_rules(snapshot) and not self.has_live_forward(),'Mixed profile preimage.')
            c=self.profile_context();a.require(c is not None,'Profile catalogue unavailable.')
            a.require(all(a.profile_binding_matches(r,c) for r in snapshot['rules']),'Profile definition changed.')
            a.require(self.list==snapshot['rules'],'Simulated host preimage differs.')
            result.update(profileCatalogSha256=c['catalogSha256'],hostChains=self.host_image())
        return result
    def verify_route_reload_guard(self,guard):
        if 'profileCatalogSha256' not in guard:
            if 'hostChains' in guard:
                a.require(not self.has_live_profiles(),'Unqualified app in annotation guard.')
                return dict(chains=self.route_live_snapshot(self.route_reload_policy()),hostChains=self.host_image())
            return super().verify_route_reload_guard(guard)
        c=self.profile_context()
        a.require(c is not None and c['catalogSha256']==guard['profileCatalogSha256'],'Profile catalogue changed.')
        a.require(self.live_valid,'Live policy drift.')
        return dict(chains=self.route_live_snapshot(self.route_reload_policy()),hostChains=self.host_image())
    def reload_restored(self,snapshot,guard=None,after_guard=None):
        if guard is None or 'hostChains' not in guard:return super().reload_restored(snapshot,guard,after_guard)
        current=self.verify_route_reload_guard(guard)
        before={k:guard[k] for k in ('chains','hostChains')}
        after={k:after_guard[k] for k in ('chains','hostChains')} if after_guard is not None else before
        a.require(current in (before,after),'Unexpected simulated profile live chain.')
        self.reloads+=1;self.restore(snapshot)
    def has_live_profiles(self):return self.live_profile_extra or any(a.profile_rule(r) for r in self.list)
    def has_live_annotations(self):return self.live_annotation_extra or any(a.annotated_rule(r) and r.get('logMode')!='none' for r in self.list)
    def has_live_routed_rules(self):
        return super().has_live_routed_rules() or self.has_live_profiles() or self.has_live_annotations()
    def profile_console_preimage(self,snapshot,lines):
        a.require(self.list==snapshot['rules'] and not self.live_profile_extra and not self.live_annotation_extra,'Console host preimage not restored.')
        result=super().route_guard(snapshot,lines);result['hostChains']=self.host_image();return result


class ProfileHarness:
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.backend=ProfileBackend()
        self.manager=a.SafeApply(self.backend,state=pathlib.Path(self.temp.name),clock=lambda:100,wall=lambda:1000,boot=lambda:'boot')
    def send(self,op,**kwargs):return self.manager.dispatch('alice',dict(op=op,actor='alice',**kwargs))
    def create(self,r):
        p=self.send('preview',change=dict(operation='create',index=None,rule=r))
        self.send('apply',changeId=p['changeId']);return p['changeId']
    def row_change(self,r,op,new=None):
        inv=self.send('firewall-rules')
        row=next(x for x in inv['rules'] if x['rule']==r)
        p=self.send('preview',change=dict(operation=op,index=row['position'],rule=new,snapshot=inv['snapshot'],identity=row['identity']))
        self.send('apply',changeId=p['changeId']);return p['changeId']


class ProfileManagerTests(ProfileHarness,unittest.TestCase):
    def test_profile_lifecycle_and_sticky_catalogue_drift(self):
        r=prof();cid=self.create(r)
        self.assertTrue(self.manager.pending()['routeGuard']['hostChains'] is not None)
        self.send('confirm',changeId=cid)
        disabled=self.row_change(r,'rule-disable')
        self.send('confirm',changeId=disabled)
        saved=self.manager.disabled_preimage()
        cid=self.row_change(r,'rule-enable')
        self.send('rollback',changeId=cid)
        self.assertEqual(self.manager.disabled_preimage(),saved)
        cid=self.row_change(r,'rule-enable');self.send('confirm',changeId=cid)
        cid=self.row_change(r,'update',dict(r,action='deny'))
        self.backend.ctx=context(digest='d'*64)
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.send('rollback',changeId=cid)
        self.assertTrue(self.manager.pending()['profileRecoveryOnly'])
        self.assertIsNotNone(self.backend.restored_files)
        self.backend.ctx=context()
        with self.assertRaisesRegex(a.Rejected,'confirmation refused'):self.send('confirm',changeId=cid)
        self.send('rollback',changeId=cid)
        self.assertIsNone(self.manager.pending());self.assertIn(r,self.backend.list)
        cid=self.row_change(r,'delete');self.send('confirm',changeId=cid)
        self.assertEqual(self.backend.list,[rule(22)])
    def test_unqualified_external_profile_sticky_no_reload(self):
        initial=copy.deepcopy(self.backend.list)
        cid=self.create(rule(18090))
        self.backend.list.append(prof())
        with mock.patch.object(self.backend,'restore',wraps=self.backend.restore) as restore:
            with self.assertRaisesRegex(a.Rejected,'Unexpected application profile drift'):self.send('rollback',changeId=cid)
            self.assertTrue(self.manager.pending()['unexpectedProfileDrift'])
            self.backend.list.remove(prof())
            # Old afterimage now matches but cannot confirm or reload.
            with self.assertRaisesRegex(a.Rejected,'confirmation refused'):self.send('confirm',changeId=cid)
            with self.assertRaisesRegex(a.Rejected,'Unexpected application profile drift'):self.send('rollback',changeId=cid)
            restore.assert_not_called()
            self.backend.list=initial
            self.send('rollback',changeId=cid)
            self.assertIsNone(self.manager.pending());restore.assert_not_called()

    def test_live_only_profile_drift_sticky_even_if_old_afterimage_returns(self):
        initial=copy.deepcopy(self.backend.list)
        cid=self.create(rule(18090))
        self.backend.live_profile_extra=True
        with self.assertRaisesRegex(a.Rejected,'Unexpected application profile drift'):self.send('rollback',changeId=cid)
        self.assertTrue(self.manager.pending()['unexpectedProfileDrift'])
        self.backend.live_profile_extra=False
        with self.assertRaisesRegex(a.Rejected,'confirmation refused'):self.send('confirm',changeId=cid)
        self.backend.list=initial
        self.send('rollback',changeId=cid)
        self.assertIsNone(self.manager.pending())


class MixedModeCompositionTests(ProfileHarness,unittest.TestCase):
    # Same simulated transaction harness, plus merge-specific cross-mode proof.
    def test_same_rule_and_active_mixed_modes_refused(self):
        profile=prof();annotation=dict(rule(18100),logMode='log',comment='fixture')
        routed=dict(family=4,action='allow',protocol='tcp',source='198.18.40.2/32',destination='198.18.41.2/32',portStart=None,portEnd=None,sourcePorts=[[30000,30000]],destinationPorts=[[18102,18102]],direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
        for fields in (dict(logMode='none',comment=None),dict(logMode='log',comment='test')):
            with self.assertRaisesRegex(a.Rejected,'cannot be combined'):a.normalized_rule(dict(profile,**fields),set())
        for active,other in ((profile,annotation),(profile,routed),(annotation,profile),(routed,profile)):
            self.backend.list=[rule(22)]
            cid=self.create(active);self.send('confirm',changeId=cid)
            before=copy.deepcopy(self.backend.list)
            with self.assertRaises(a.Rejected):self.send('preview',change=dict(operation='create',index=None,rule=other))
            inv=self.send('firewall-rules')['ruleCapabilities']
            if a.profile_rule(active):
                self.assertFalse(inv['annotationSelectors']['available']);self.assertFalse(inv['routeSelectors']['available'])
            else:self.assertFalse(inv['applicationProfileSelectors']['available'])
            self.assertEqual(self.backend.list,before);self.assertIsNone(self.manager.pending())
    def test_cross_mode_sticky_guarded_original_exact_remediation(self):
        profile=prof();annotation=dict(rule(18100),logMode='log',comment='fixture')
        routed=dict(family=4,action='allow',protocol='tcp',source='198.18.40.2/32',destination='198.18.41.2/32',portStart=None,portEnd=None,sourcePorts=[[30000,30000]],destinationPorts=[[18102,18102]],direction='route',interface=None,inputInterface='eth0',outputInterface='wf-other')
        for active,external in ((profile,annotation),(annotation,profile),(profile,routed),(routed,profile)):
            self.backend.list=[rule(22)]
            cid=self.create(active);self.send('confirm',changeId=cid)
            pre=copy.deepcopy(self.backend.list);cid=self.create(rule(18110))
            after=copy.deepcopy(self.backend.list);self.backend.list.append(external)
            reloads=self.backend.reloads
            with self.assertRaisesRegex(a.Rejected,'Unexpected (annotation|application profile) drift'):self.send('rollback',changeId=cid)
            self.assertEqual(self.backend.restored_files['rules'],pre);self.assertEqual(self.backend.reloads,reloads)
            self.assertTrue(self.manager.pending().get('unexpectedAnnotationDrift') or self.manager.pending().get('unexpectedProfileDrift'))
            self.backend.list=after
            with self.assertRaisesRegex(a.Rejected,'confirmation refused'):self.send('confirm',changeId=cid)
            with self.assertRaisesRegex(a.Rejected,'Unexpected (annotation|application profile) drift'):self.send('rollback',changeId=cid)
            self.backend.list=pre;self.send('rollback',changeId=cid)
            self.assertIsNone(self.manager.pending());self.assertEqual(self.backend.reloads,reloads)
    def test_mixed_live_only_both_sticky_and_canonical_console_proof(self):
        before=copy.deepcopy(self.backend.list);cid=self.create(rule(18110));after=copy.deepcopy(self.backend.list)
        self.backend.live_profile_extra=True;self.backend.live_annotation_extra=True
        with self.assertRaisesRegex(a.Rejected,'Unexpected application profile drift'):self.send('rollback',changeId=cid)
        self.assertTrue(self.manager.pending()['unexpectedAnnotationDrift']);self.assertTrue(self.manager.pending()['unexpectedProfileDrift'])
        self.backend.live_profile_extra=False;self.backend.live_annotation_extra=False;self.backend.list=after
        with self.assertRaisesRegex(a.Rejected,'confirmation refused'):self.send('confirm',changeId=cid)
        self.backend.list=before;self.send('rollback',changeId=cid)
        self.assertIsNone(self.manager.pending());self.assertEqual(self.backend.reloads,0)


class MixedOwnedChainProofTests(unittest.TestCase):
    def test_real_guard_rejects_mixed_persisted_and_live_modes_before_any_reload(self):
        r=prof();b=a.Backend()
        profile_tuple='### tuple ### allow tcp 18080 198.18.0.1 any 198.18.0.2 WF%20A2%20Probe%20TCP - in'
        annotated_tuple='### tuple ### allow_log tcp 18100 198.18.0.1 any 198.18.0.2 in'
        routed_tuple='### tuple ### route:allow tcp 18102 198.18.41.2 30000 198.18.40.2 in_eth0!out_wf-other'
        for snap,kw in ((snapshot([profile_tuple,annotated_tuple]),dict(profile=True)),(snapshot([profile_tuple,routed_tuple]),dict(profile=True)),(snapshot([profile_tuple]),dict(host=True)),(snapshot([profile_tuple]),{})):
            with mock.patch.object(b,'route_reload_policy',return_value={'digest':'a'*64}),mock.patch.object(b,'route_live_snapshot') as probe:
                with self.assertRaises(a.Rejected):b.route_guard(snap,[],**kw)
                probe.assert_not_called()
        empty=snapshot([]);direct="-A ufw-user-input -m comment --comment opaque -j ACCEPT"
        with mock.patch.object(b,'route_reload_policy',return_value={'digest':'a'*64}),mock.patch.object(b,'route_live_snapshot',return_value=({'4':[],'6':[]},{'4':direct,'6':''})):
            with self.assertRaisesRegex(a.Rejected,'Unqualified live application profile'):b.route_guard(empty,[],host=True)
        with mock.patch.object(b,'route_reload_policy',return_value={'digest':'a'*64}),mock.patch.object(b,'profile_context',return_value=context(r)),mock.patch.object(b,'route_live_snapshot',return_value=({'4':['external'],'6':[]},{'4':'','6':''})):
            with self.assertRaisesRegex(a.Rejected,'cannot coexist with live routed'):b.route_guard(empty,[],profile=True)
