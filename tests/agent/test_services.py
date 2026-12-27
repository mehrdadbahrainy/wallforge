import pathlib,tempfile,unittest,copy
from unittest.mock import patch
from test_safe_apply import a,Backend
class ToggleBackend(Backend):
    def __init__(self):super().__init__();self.current='active'
    def state(self):return self.current
    def toggle_snapshot(self):return {'rules':copy.deepcopy(self.list),'config':self.current}
    def toggle(self,target):self.current=target
    def restore_toggle(self,snapshot,target):self.list=copy.deepcopy(snapshot['rules']);self.current=target
class ServiceTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.backend=ToggleBackend();self.now=1;self.agent=a.SafeApply(self.backend,pathlib.Path(self.tmp.name),lambda:self.now,lambda:self.now,lambda:'boot')
    def tearDown(self):self.tmp.cleanup()
    def dispatch(self,op,**kw):return self.agent.dispatch('alice',dict(op=op,actor='alice',**kw))
    def test_toggle_and_timeout(self):
        p=self.dispatch('preview',change={'operation':'disable','index':None,'rule':None});c=p['changeId'];self.assertTrue(self.dispatch('apply',changeId=c)['pending']);self.assertEqual(self.backend.state(),'inactive');self.now+=91;self.assertTrue(self.agent.recover());self.assertEqual(self.backend.state(),'active')
        c=self.dispatch('preview',change={'operation':'disable','index':None,'rule':None})['changeId'];self.dispatch('apply',changeId=c);self.dispatch('confirm',changeId=c);self.assertEqual(self.backend.state(),'inactive')
        c=self.dispatch('preview',change={'operation':'enable','index':None,'rule':None})['changeId'];self.dispatch('apply',changeId=c);self.dispatch('confirm',changeId=c);self.assertEqual(self.backend.state(),'active')
    def test_control_allowlist(self):
        with patch.object(a,'run_fixed',return_value='inactive') as run:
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
        def fixed(binary,args):
            if args[0]=='list-unit-files':return 'nginx.service enabled enabled\nwallforge-api.service enabled enabled\n'
            if args[0]=='list-units':return 'nginx.service loaded active running Nginx\n'
            if args[0]=='policy':return 'Installed: (none)\nCandidate: 1.0\n'
            if args[0]=='show':return 'inactive\nsuccess\n'
            return '{"MESSAGE":"password=abc token=hello","__REALTIME_TIMESTAMP":"123"}\n'
        with patch.object(a,'run_fixed',side_effect=fixed):
            inventory=self.dispatch('services-inventory');self.assertEqual(inventory['units'][0]['active'],'active');self.assertEqual(inventory['catalog'][0]['candidate'],'1.0');self.assertNotIn('abc',self.dispatch('services-logs',unit='nginx.service')['entries'][0]['message'])
            with self.assertRaises(a.Rejected):self.dispatch('services-logs',unit='wallforge-agent.service')
