import importlib.util
import copy
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT=pathlib.Path(__file__).parents[2]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj);return obj
a=module('transaction','ops/agent/wallforge-apt-transactions.py')
agent=module('agent','ops/agent/wallforge-agent.py')

class Config:
    def find(self,key):return 'amd64'
class AptPkg:
    config=Config()
    @staticmethod
    def version_compare(x,y):return (x>y)-(x<y)

class Version:
    def __init__(self,v,origin=True,priority='optional',sha='a'*64,arch='amd64'):
        self.version=v;self.record={'SHA256':sha,'Priority':priority};self.architecture=arch
        self.origins=[SimpleNamespace(archive='noble',trusted=origin,origin='Ubuntu',component='main')]
class Package:
    def __init__(self,name,old=None,new='2',trusted=True,essential=False,priority='optional'):
        self.name=name;self.installed=Version(old) if old else None;self.candidate=Version(new,trusted,priority)
        self.essential=essential;self.marked_delete=False;self.marked_downgrade=False;self.marked_reinstall=False;self.marked=False;self.dependency=None
    def mark_install(self,**kw):
        assert kw==dict(auto_fix=True,auto_inst=True,from_user=self.installed is None)
        self.marked=True
        if self.dependency:self.dependency.marked=True
class Cache:
    required_download=100;required_space=20;broken_count=0
    def __init__(self,*packages):self.pkgs={p.name:p for p in packages}
    def __contains__(self,name):return name in self.pkgs
    def __getitem__(self,name):return self.pkgs[name]
    def __iter__(self):return iter(self.pkgs.values())
    def get_changes(self):return [p for p in self if p.marked]
def req(op,names,selection='selected'):return dict(operation=op,selection=selection,packages=names)
class PlannerTests(unittest.TestCase):
    def test_exact_package_dependency_graph_and_digest_bound(self):
        main=Package('fixture-app');dep=Package('fixture-dep');main.dependency=dep
        p,fp=a.resolve(Cache(main,dep),AptPkg,req('install',['fixture-app']),set(),'metadata-a')
        self.assertTrue(p['canConfirm']);self.assertEqual([x['name'] for x in p['changes']],['fixture-app','fixture-dep'])
        self.assertEqual([x['requested'] for x in p['changes']],[True,False])
        dep.candidate.record['SHA256']='b'*64
        self.assertNotEqual(fp,a.resolve(Cache(main,dep),AptPkg,req('install',['fixture-app']),set(),'metadata-a')[1])
    def test_injection_and_invalid_selection_rejected(self):
        for value in (req('install',['-y']),req('install',['http://evil']),req('upgrade',['redis=2']),req('install',['a;b']),req('install',['a:*']),req('install',[],'all'),req('upgrade',['foo','foo'])):
            with self.assertRaises(a.PlanRejected):a.normalize(value)
    def test_protected_held_untrusted_old_and_essential(self):
        for pkg,held in [(Package('systemd','1'),set()),(Package('app','1'),{'app'}),(Package('app','1',trusted=False),set()),
                         (Package('app','3','2'),set()),(Package('app','1',essential=True),set()),
                         (Package('app','1',priority='required'),set()),(Package('libssl3','1'),set())]:
            p,fp=a.resolve(Cache(pkg),AptPkg,req('upgrade',[pkg.name]),held,'meta')
            self.assertFalse(p['canConfirm']);self.assertIsNone(fp)
    def test_all_eligible_excludes_protected_and_held(self):
        safe=Package('fixture-app','1');protected=Package('ufw','1');held=Package('fixture-hold','1')
        p,fp=a.resolve(Cache(safe,protected,held),AptPkg,req('upgrade',[],'all'),{'fixture-hold'},'meta')
        self.assertTrue(p['canConfirm']);self.assertEqual(p['requested'],['fixture-app'])
        self.assertEqual({row['name'] for row in p['blocked']},{'ufw','fixture-hold'})
    def test_implicit_removal_or_protected_dependency_never_confirmable(self):
        for dep in [Package('systemd','1'),Package('fixture-dep','1')]:
            main=Package('fixture-app');main.dependency=dep
            if dep.name=='fixture-dep':dep.marked_delete=True
            p,fp=a.resolve(Cache(main,dep),AptPkg,req('install',['fixture-app']),set(),'meta')
            self.assertFalse(p['canConfirm']);self.assertIsNone(fp)
    def test_unsigned_origin_and_digest_refused(self):
        for version in [Version('2',origin=False),Version('2',sha='bad')]:
            with self.assertRaises(a.PlanRejected):a.candidate_trust(version)
    def test_all_limits_do_not_silently_truncate(self):
        cache=Cache(*(Package(f'fixture-{i}','1') for i in range(101)))
        p,fp=a.resolve(cache,AptPkg,req('upgrade',[],'all'),set(),'meta')
        self.assertFalse(p['canConfirm']);self.assertEqual(p['requested'],[])
        self.assertIn('exceed',p['blocked'][0]['reason'])
        cache=Cache(*(Package(f'fixture-{i}','1',essential=True) for i in range(201)))
        p,fp=a.resolve(cache,AptPkg,req('upgrade',[],'all'),set(),'meta')
        self.assertFalse(p['canConfirm']);self.assertEqual(len(p['blocked']),1)
    def test_held_package_is_installed_but_remains_blocked(self):
        pkg=Package('fixture-held','1')
        self.assertFalse(a.inventory(Cache(pkg),{'fixture-held'},AptPkg)[0]['eligible'])
        result=SimpleNamespace(stdout=b'fixture-held\thold ok installed\t1\n',returncode=0)
        with mock.patch.object(a.subprocess,'run',return_value=result):
            row=a.verify_versions([{'name':'fixture-held','candidateVersion':'2'}])[0]
        self.assertEqual(row['observedVersion'],'1');self.assertEqual(row['verification'],'unverified')
    def test_expiry_rechecked_after_actual_lock_acquisition(self):
        class Lock:
            def __enter__(self):return self
            def __exit__(self,*args):return False
        fake_pkg=SimpleNamespace(FileLock=lambda _:Lock(),SystemLock=lambda:Lock())
        with mock.patch.object(a,'apt_setup',return_value=(None,fake_pkg)),mock.patch.object(a.time,'time',side_effect=[1,121]),mock.patch.object(a,'config_fingerprint') as digest:
            with self.assertRaisesRegex(a.PlanRejected,'expired while waiting'):
                a.apply_verified({'fingerprint':'digest','expiresEpoch':120})
            digest.assert_not_called()
    def test_legacy_fixed_initial_only_fresh_signed_dependencies(self):
        main=Package('openssh-server');dep=Package('openssh-client');main.dependency=dep
        graph=a.resolve_legacy_initial(Cache(main,dep),AptPkg,'openssh-server',set())
        self.assertEqual({row['name'] for row in graph},{'openssh-server','openssh-client'})
        old=Package('libssl3','1');main=Package('openssh-server');main.dependency=old
        with self.assertRaises(a.PlanRejected):a.resolve_legacy_initial(Cache(main,old),AptPkg,'openssh-server',set())
        with self.assertRaises(a.PlanRejected):a.resolve_legacy_initial(Cache(Package('ufw','1')),AptPkg,'ufw',set())
        with self.assertRaises(a.PlanRejected):a.resolve_legacy_initial(Cache(Package('arbitrary-app')),AptPkg,'arbitrary-app',set())
    def test_fixed_absent_status_only(self):
        for code,data,expected in [(1,b'',True),(0,b'install ok installed',False),(0,b'hold ok installed',False),(0,b'deinstall ok config-files',True)]:
            p=SimpleNamespace(returncode=code,stdout=data)
            with mock.patch.object(agent.subprocess,'run',return_value=p):
                self.assertEqual(agent.fixed_initial_absent('openssh-server'),expected)
        with self.assertRaises(agent.Rejected):agent.fixed_initial_absent('arbitrary-app')
    def test_graph_changes_invalidate_plan(self):
        p=Package('fixture-app','1')
        _,first=a.resolve(Cache(p),AptPkg,req('upgrade',['fixture-app']),set(),'meta')
        _,second=a.resolve(Cache(p),AptPkg,req('upgrade',['fixture-app']),set(),'different')
        self.assertNotEqual(first,second)

class Backend:
    pass
class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.clock=10
        self.a=agent.SafeApply(Backend(),pathlib.Path(self.temp.name),lambda:self.clock,lambda:1000+self.clock,lambda:'boot')
        public=a.public_plan(['fixture-app'],[],[dict(name='fixture-app',action='install',installedVersion=None,candidateVersion='1',origin='Ubuntu',requested=True)],can=True);public['operation']='install'
        self.result={'public':public,'fingerprint':'a'*64}
    def tearDown(self):self.temp.cleanup()
    def preview(self,actor='alice'):
        with mock.patch.object(agent,'legacy_package_busy',return_value=False),mock.patch.object(agent,'package_query',return_value=copy.deepcopy(self.result)):
            return self.a.dispatch(actor,dict(op='packages-plan',actor=actor,request=req('install',['fixture-app'])))
    def test_plan_actor_expiry_and_queued_lease(self):
        p=self.preview();pid=p['planId']
        with mock.patch.object(agent,'legacy_package_busy',return_value=False),mock.patch.object(agent,'run_fixed',return_value='activating\n'):
            with self.assertRaises(agent.Rejected):self.a.dispatch('bob',dict(op='packages-confirm',actor='bob',planId=pid))
            job=self.a.dispatch('alice',dict(op='packages-confirm',actor='alice',planId=pid))
            self.assertEqual(job['state'],'queued')
            self.assertTrue(self.a.package_busy())
            self.assertEqual(self.a.dispatch('alice',dict(op='packages-job',actor='alice',jobId=None))['jobId'],job['jobId'])
            with self.assertRaises(agent.Rejected):self.a.dispatch('bob',dict(op='packages-job',actor='bob',jobId=job['jobId']))
            with self.assertRaises(agent.Rejected):self.a.dispatch('alice',dict(op='packages-confirm',actor='alice',planId=pid))
    def test_new_preview_supersedes_only_same_actor(self):
        old=self.preview('alice')['planId'];bob=self.preview('bob')['planId'];new=self.preview('alice')['planId']
        self.assertNotEqual(old,new);self.assertEqual(set(self.a.package_plans),{bob,new})
        with mock.patch.object(agent,'legacy_package_busy',return_value=False),mock.patch.object(agent,'run_fixed',return_value='activating'):
            with self.assertRaises(agent.Rejected):self.a.dispatch('alice',dict(op='packages-confirm',actor='alice',planId=old))
            self.assertIsNone(agent.package_active_id(self.a))
            self.assertEqual(self.a.dispatch('alice',dict(op='packages-confirm',actor='alice',planId=new))['state'],'queued')
    def test_actor_capacity_never_silently_evicts_others_and_ttl_frees(self):
        ids={self.preview('actor'+str(i))['planId'] for i in range(agent.PACKAGE_PLAN_ACTORS)}
        with self.assertRaisesRegex(agent.Rejected,'Too many active'):
            self.preview('extra')
        self.assertEqual(set(self.a.package_plans),ids)
        self.clock+=agent.PACKAGE_PLAN_SECONDS+1
        self.assertIn(self.preview('extra')['planId'],self.a.package_plans)
        self.assertEqual(len(self.a.package_plans),1)
    def test_expired_plan_denied(self):
        p=self.preview();self.clock+=agent.PACKAGE_PLAN_SECONDS+1
        with mock.patch.object(agent,'legacy_package_busy',return_value=False):
            with self.assertRaises(agent.Rejected):self.a.dispatch('alice',dict(op='packages-confirm',actor='alice',planId=p['planId']))

if __name__=='__main__':unittest.main()
