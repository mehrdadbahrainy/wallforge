import pathlib,tempfile,unittest,copy,subprocess
from unittest.mock import patch
from test_safe_apply import a,Backend
class ToggleBackend(Backend):
    def __init__(self):super().__init__();self.current='active'
    def state(self):return self.current
    def toggle_snapshot(self):return {'rules':copy.deepcopy(self.list),'config':self.current}
    def toggle(self,target):self.current=target
    def restore_toggle_files(self,snapshot):self.restored_files=copy.deepcopy(snapshot)
    def restore_toggle(self,snapshot,target):self.list=copy.deepcopy(snapshot['rules']);self.current=target
class ServiceTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.backend=ToggleBackend();self.now=1;self.agent=a.SafeApply(self.backend,pathlib.Path(self.tmp.name),lambda:self.now,lambda:self.now,lambda:'boot')
    def tearDown(self):self.tmp.cleanup()
    def dispatch(self,op,**kw):return self.agent.dispatch('alice',dict(op=op,actor='alice',**kw))
    def test_toggle_and_timeout(self):
        p=self.dispatch('preview',change={'operation':'disable','index':None,'rule':None});c=p['changeId'];self.assertTrue(self.dispatch('apply',changeId=c)['pending']);self.assertEqual(self.backend.state(),'inactive');self.now+=91;self.assertTrue(self.agent.recover());self.assertEqual(self.backend.state(),'active')
        c=self.dispatch('preview',change={'operation':'disable','index':None,'rule':None})['changeId'];self.dispatch('apply',changeId=c);self.dispatch('confirm',changeId=c);self.assertEqual(self.backend.state(),'inactive')
        c=self.dispatch('preview',change={'operation':'enable','index':None,'rule':None})['changeId'];self.dispatch('apply',changeId=c);self.dispatch('confirm',changeId=c);self.assertEqual(self.backend.state(),'active')
    def test_live_only_forward_entries_block_toggle_preview_apply_and_pending_recovery(self):
        change={'operation':'disable','index':None,'rule':None}
        self.backend.live_extra=True
        with self.assertRaises(a.Rejected):self.dispatch('preview',change=change)
        self.backend.live_extra=False
        cid=self.dispatch('preview',change=change)['changeId'];self.backend.live_extra=True
        with self.assertRaises(a.Rejected):self.dispatch('apply',changeId=cid)
        self.assertIsNone(self.agent.pending());self.assertEqual(self.backend.state(),'active')
        self.backend.live_extra=False
        cid=self.dispatch('preview',change=change)['changeId'];self.dispatch('apply',changeId=cid)
        self.backend.live_extra=True
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.dispatch('rollback',changeId=cid)
        self.assertEqual(self.backend.state(),'inactive');self.assertIsNotNone(self.agent.pending())
        self.assertEqual(self.backend.restored_files['config'],'active')
        self.backend.live_extra=False;self.agent.recover(force=True)
        self.assertEqual(self.backend.state(),'active');self.assertIsNone(self.agent.pending())
        cid=self.dispatch('preview',change=change)['changeId'];self.dispatch('apply',changeId=cid)
        restore=self.backend.restore_toggle
        def drift_during_toggle(snapshot,target):
            restore(snapshot,target);self.backend.live_extra=True
        self.backend.restore_toggle=drift_during_toggle
        with self.assertRaisesRegex(a.Rejected,'live rollback unverified'):self.dispatch('rollback',changeId=cid)
        self.assertEqual(self.backend.state(),'active');self.assertIsNotNone(self.agent.pending())
        self.backend.restore_toggle=restore;self.backend.live_extra=False
        self.agent.recover(force=True);self.assertIsNone(self.agent.pending())
    def test_actual_global_restore_rechecks_empty_owned_forward_after_toggle(self):
        backend=a.Backend();snapshot={}
        with patch.object(backend,'restore_toggle_files') as durable,patch.object(backend,'toggle'),patch.object(backend,'state',return_value='active'),patch.object(backend,'toggle_snapshot',return_value=snapshot),patch.object(backend,'has_live_routed_rules',return_value=True):
            with self.assertRaises(a.LiveRouteUnverified):backend.restore_toggle(snapshot,'active')
            self.assertEqual(durable.call_count,2)
    def test_control_allowlist(self):
        with patch.object(a,'run_fixed',return_value='inactive') as run,patch.object(a,'fixed_initial_absent',return_value=True):
            for unit,op in [('ssh.service','stop'),('wallforge-api.service','stop'),('nginx.service;id','start'),('evil','install')]:
                with self.assertRaises(a.Rejected):self.dispatch('services-action',unit=unit,action=op,acknowledged=True)
            with self.assertRaises(a.Rejected):self.dispatch('services-action',unit='nginx.service',action='start',acknowledged=False)
            run.assert_not_called();self.assertTrue(self.dispatch('services-action',unit='nginx.service',action='start',acknowledged=True)['accepted']);run.assert_called_with('/usr/bin/systemctl',['start','nginx.service'],timeout=35)
            run.return_value='proxy_pass https://127.0.0.1:5443;';
            with self.assertRaises(a.Rejected):self.dispatch('services-action',unit='nginx.service',action='stop',acknowledged=True)
            run.return_value='inactive'
            self.dispatch('services-action',unit='nginx',action='install',acknowledged=True);run.assert_called_with('/usr/bin/systemctl',['start','--no-block','wallforge-install@nginx.service'],timeout=35)
            self.dispatch('services-action',unit='nginx.service',action='disable',acknowledged=True);run.assert_called_with('/usr/bin/systemctl',['start','wallforge-boot-policy@nginx-disable.service'],timeout=35)
    def test_read_only_never_holds_rollback_lock(self):
        with patch.object(self.agent,'lock',side_effect=AssertionError('read blocked recovery lock')):
            with patch.object(a,'services_inventory',return_value={'units':[]}):self.assertEqual(self.dispatch('services-inventory'),{'units':[]})
            with patch.object(a,'service_logs',return_value={'entries':[]}):self.assertEqual(self.dispatch('services-logs',unit='nginx.service'),{'entries':[]})
    def test_inventory_and_logs(self):
        def fixed(binary,args,**kwargs):
            if args[0]=='list-unit-files':return 'nginx.service enabled enabled\nwallforge-api.service enabled enabled\n'
            if args[0]=='list-units':return 'nginx.service loaded active running Nginx\n'
            if binary=='/usr/bin/apt-cache':return ''.join(f'{name}:\n  Installed: (none)\n  Candidate: 1.0\n' for name in a.CATALOG)
            if args[0]=='show':return 'inactive\nsuccess\n'
            return '{"MESSAGE":"password=abc token=hello","__REALTIME_TIMESTAMP":"123"}\n'
        with patch.object(a,'run_fixed',side_effect=fixed):
            inventory=self.dispatch('services-inventory');self.assertEqual(inventory['units'][0]['active'],'active');self.assertEqual(inventory['catalog'][0]['candidate'],'1.0');self.assertNotIn('abc',self.dispatch('services-logs',unit='nginx.service')['entries'][0]['message'])
            with self.assertRaises(a.Rejected):self.dispatch('services-logs',unit='wallforge-agent.service')

    def test_selected_policy_cache_race_and_bounded_retry(self):
        command=['-o','Dir::Cache::pkgcache=','-o','Dir::Cache::srcpkgcache=','policy',*a.CATALOG]
        ready=''.join(f'{name}:\n  Installed: (none)\n  Candidate: 1.0\n' for name in a.CATALOG)
        failures=[subprocess.CompletedProcess([],100,b'',b"E: Cache is out of sync, can't x-ref a package file"),subprocess.CompletedProcess([],0,ready.encode(),b'')]
        with patch.object(a.subprocess,'run',side_effect=failures) as run,patch.object(a.time,'sleep') as sleep:
            vals,status=a.selected_package_policy();self.assertEqual(status,'ready');self.assertEqual(vals['ufw']['Candidate'],'1.0');self.assertEqual(run.call_count,2);sleep.assert_called_once_with(0.1)
            self.assertEqual(run.call_args.args[0],['/usr/bin/timeout','--signal=TERM','--kill-after=2s','8s','/usr/bin/apt-cache',*command]);self.assertEqual(run.call_args.kwargs['env'],{'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
        for diagnostic,code,status,count in [(b"E: Cache is out of sync, can't x-ref a package file",100,'retryable',2),(b'Permission denied secret stderr',100,'unavailable',1),(b'cache is out of sync',124,'unavailable',1)]:
            with patch.object(a.subprocess,'run',return_value=subprocess.CompletedProcess([],code,b'',diagnostic)) as run,patch.object(a.time,'sleep'):
                self.assertEqual(a.selected_package_policy(),({},status));self.assertEqual(run.call_count,count)
    def test_inventory_remains_available_when_package_metadata_unknown(self):
        def fixed(binary,args,**kwargs):
            if args[0]=='list-unit-files':return 'nginx.service enabled enabled\n'
            if args[0]=='list-units':return 'nginx.service loaded active running Nginx\n'
            if args[0]=='show':return 'activating\nsuccess\n'
            raise AssertionError('unexpected command')
        for status in ('retryable','unavailable','ready'):
            with patch.object(a,'run_fixed',side_effect=fixed),patch.object(a,'selected_package_policy',return_value=({},status)),patch.object(self.agent,'lock',side_effect=AssertionError('recovery lock held')):
                inventory=self.dispatch('services-inventory');self.assertEqual(inventory['units'][0]['active'],'active');self.assertEqual(len(inventory['catalog']),3)
                for item in inventory['catalog']:
                    self.assertEqual(item['metadataState'],'unavailable' if status=='ready' else status);self.assertEqual(item['installed'],'unknown');self.assertEqual(item['candidate'],'unknown');self.assertIn('activating',item['job'])
        with patch.object(a,'run_fixed',return_value='ufw:\n  Installed: (none)\n  Candidate: invalid version\nnginx:\n  Installed: 1.2\n  Candidate: 1:2.3~noble-1\n'):
            vals,status=a.selected_package_policy();self.assertEqual(status,'ready');self.assertNotIn('Candidate',vals['ufw']);self.assertEqual(vals['nginx']['Candidate'],'1:2.3~noble-1')
