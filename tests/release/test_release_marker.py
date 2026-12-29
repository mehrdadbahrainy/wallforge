import copy
import importlib.util
import pathlib
import types
import unittest

spec=importlib.util.spec_from_file_location('marker',pathlib.Path(__file__).parents[2]/'ops/release/release_marker.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BASE='a'*40;HEAD='b'*40;TREE='c'*40;MAIN='d'*40;SYN='e'*40;PR=112

def logs(sha=SYN,pr=PR):
    target=f'refs/remotes/pull/{pr}/merge';t='2026-12-29T00:40:01.0000000Z '
    return '\n'.join(t+x for x in [f'[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +{sha}:{target}',f'[command]/usr/bin/git checkout --progress --force {target}','##[endgroup]','[command]/usr/bin/git log -1 --format=%H',sha])

def marker(phase,id='0'):
    return {'source_tree':TREE,'release':{'mode':phase,'release_id':id,'source':MAIN,'version':'0.3.15','pr':'112','gates':'{"strict":1,"apt":2}','allow_hosted_cgroup_blocker':False}}

class Fake:
    def __init__(self):
        self.core=types.SimpleNamespace(GATES={'strict':('strict.yml','pull_request',{'c','b','j'}),'apt':('apt.yml','pull_request',{'a'})})
        self.parents=[{'sha':BASE},{'sha':HEAD}];self.jobs={1:[{'id':i,'name':n,'status':'completed','conclusion':'success'} for i,n in ((1,'c'),(2,'b'),(3,'j'))],2:[{'id':4,'name':'a','status':'completed','conclusion':'success'}]};self.runs={i:{'id':i,'head_sha':HEAD,'head_repository':{'id':m.REPO_ID},'event':'pull_request','path':'.github/workflows/'+name+'.yml','status':'completed','conclusion':'success','pull_requests':[]} for i,name in ((1,'strict'),(2,'apt'))};self.logsmap={i:logs() for i in range(1,5)};self.obj={'sha':SYN,'tree':{'sha':TREE},'parents':self.parents}
    def api(self,path,payload=None,method='GET'):
        p=path.removeprefix(f'repos/{m.REPO}/')
        if p==f'git/commits/{MAIN}':return {'parents':self.parents,'tree':{'sha':TREE}}
        if p==f'git/commits/{SYN}':return self.obj
        if p==f'pulls/{PR}':return {'merged':True,'merge_commit_sha':MAIN,'head':{'sha':HEAD,'repo':{'id':m.REPO_ID}},'base':{'ref':'main','repo':{'id':m.REPO_ID}}}
        if p.startswith('actions/runs/'):
            i=int(p.split('/')[2]);return {'jobs':self.jobs[i]} if '/jobs' in p else self.runs[i]
        raise AssertionError(p)
    def logs(self,id):return self.logsmap[id]

class Contract(unittest.TestCase):
    def test_valid_checkout(self):self.assertEqual(m.synthetic_checkout_sha(logs(),PR),SYN)
    def test_wrong_pr(self):
        with self.assertRaises(m.Refused):m.synthetic_checkout_sha(logs(pr=99),PR)
    def test_missing_full_sha(self):
        with self.assertRaises(m.Refused):m.synthetic_checkout_sha(logs().replace('Z '+SYN,'Z '+'f'*40),PR)
    def test_ambiguous_fetch(self):
        with self.assertRaises(m.Refused):m.synthetic_checkout_sha(logs()+'\n'+logs(),PR)
    def test_echo_is_not_actual_checkout(self):
        with self.assertRaises(m.Refused):m.synthetic_checkout_sha(logs().replace('[command]','echo '),PR)
    def test_exact_stage_predecessor(self):self.assertEqual(m.prior_mode_inputs(marker('verify'),marker('stage')),'verify')
    def test_exact_publish_predecessor(self):self.assertEqual(m.prior_mode_inputs(marker('stage'),marker('publish','99')),'stage')
    def test_no_publish_before_stage(self):
        with self.assertRaises(m.Refused):m.prior_mode_inputs(marker('verify'),marker('publish','99'))
    def test_no_changed_gate(self):
        p=marker('stage');p['release']['gates']='{}'
        with self.assertRaises(m.Refused):m.prior_mode_inputs(marker('verify'),p)
    def test_no_changed_release_id_at_stage(self):
        with self.assertRaises(m.Refused):m.prior_mode_inputs(marker('verify'),marker('stage','99'))
    def client(self,f):return m.BoundPRClient(f,f.core,{'source':MAIN,'pr':PR,'gates':{'strict':1,'apt':2}},TREE)
    def test_missing_association_derived_from_all_jobs(self):
        f=Fake();c=self.client(f);r=c.api(f'repos/{m.REPO}/actions/runs/1');self.assertEqual(r['pull_requests'][0]['base']['sha'],BASE);self.assertEqual(len(c.proof['strict']['jobs']),3);self.assertEqual(f.runs[1]['pull_requests'],[])
    def test_no_override_contradictory_association(self):
        f=Fake();f.runs[1]['pull_requests']=[{'number':99}];c=self.client(f)
        with self.assertRaises(m.Refused):c.api(f'repos/{m.REPO}/actions/runs/1')
    def test_wrong_immutable_tree(self):
        f=Fake();f.obj['tree']['sha']='f'*40;c=self.client(f)
        with self.assertRaises(m.Refused):c.api(f'repos/{m.REPO}/actions/runs/1')
    def test_wrong_immutable_parents(self):
        f=Fake();f.obj['parents']=[{'sha':HEAD},{'sha':BASE}];c=self.client(f)
        with self.assertRaises(m.Refused):c.api(f'repos/{m.REPO}/actions/runs/1')
    def test_missing_one_job_proof(self):
        f=Fake();f.logsmap[3]='';c=self.client(f)
        with self.assertRaises(m.Refused):c.api(f'repos/{m.REPO}/actions/runs/1')
    def test_job_red_refused(self):
        f=Fake();f.jobs[1][2]['conclusion']='failure';c=self.client(f)
        with self.assertRaises(m.Refused):c.api(f'repos/{m.REPO}/actions/runs/1')

class PriorRun(unittest.TestCase):
    def make(self,stageid=99,phase='stage'):
        parent='a'*40;branch='publication/qualified-v0.3.15';chosen='verify' if phase=='verify' else 'stage-or-publish';other='stage-or-publish' if phase=='verify' else 'verify'
        class Client:
            def api(self,path):
                if '/jobs?' in path:return {'jobs':[{'id':1,'name':'preflight','conclusion':'success'},{'id':2,'name':chosen,'conclusion':'success'},{'id':3,'name':other,'conclusion':'skipped'}]}
                return {'workflow_runs':[{'id':77,'head_sha':parent,'head_branch':branch,'event':'push','path':m.WORKFLOW,'status':'completed','conclusion':'success','head_repository':{'id':m.REPO_ID},'actor':{'id':m.OWNER_ID},'triggering_actor':{'id':m.OWNER_ID},'run_attempt':1}]}
            def logs(self,id):return f'2026-12-29T00:00:00.0Z PASS exact complete draft left unpublished, numeric release ID {stageid}\n2026-12-29T00:00:01.0Z PASS exact marker phase {phase}'
        return Client(),parent,branch
    def test_prior_stage_id(self):c,p,b=self.make();m.previous_run(c,p,b,'stage',99)
    def test_wrong_prior_stage_id(self):
        c,p,b=self.make()
        with self.assertRaises(m.Refused):m.previous_run(c,p,b,'stage',100)

class Bootstrap(unittest.TestCase):
    def check(self, failure=None):
        from unittest.mock import patch, Mock
        import json
        ref='refs/heads/publication/qualified-v0.3.15'+('-r1' if failure=='recovery' else '-wrong' if failure=='branch' else '')
        event={'sender':{'id':m.OWNER_ID},'repository':{'id':m.REPO_ID},'after':HEAD,'ref':ref,'deleted':False,'forced':False,'created':True,'before':'0'*40}
        env={'GITHUB_EVENT_PATH':'event.json','GITHUB_SHA':HEAD,'GITHUB_REF':ref,'GITHUB_REPOSITORY':m.REPO,'GITHUB_REPOSITORY_ID':str(m.REPO_ID),'GITHUB_EVENT_NAME':'push','GITHUB_ACTOR_ID':str(m.OWNER_ID)}
        raw=marker('verify')
        if failure=='actor':env['GITHUB_ACTOR_ID']='99'
        if failure=='force':event['forced']=True
        if failure=='source':raw['release']['source']='f'*40
        def read(p):return json.dumps(event if str(p)=='event.json' else raw)
        def api(path):
            if path.endswith('/heads/main'):return {'object':{'type':'commit','sha':MAIN}}
            if path.endswith(ref.removeprefix('refs/')):return {'object':{'type':'commit','sha':HEAD if failure!='ref' else BASE}}
            if path.endswith('/git/commits/'+MAIN):return {'sha':MAIN,'tree':{'sha':TREE if failure!='tree' else BASE}}
            raise AssertionError(path)
        def git(*args):
            if args==('rev-parse','HEAD'):return HEAD.encode()
            if args==('rev-parse',MAIN+'^{tree}'):return TREE.encode()
            if args==('show','-s','--format=%P',HEAD):return (MAIN if failure!='parent' else BASE).encode()
            raise AssertionError(args)
        changes={('A',name) for name in m.ADDITIONS}
        if failure=='diff':changes.add(('M',m.CORE))
        core=Mock();core.parse_input.return_value={'mode':'verify'}
        with patch.dict(m.os.environ,env,clear=True),patch.object(m.pathlib.Path,'read_text',read),patch.object(m,'fixed_api',api),patch.object(m,'git',git),patch.object(m,'change_set',return_value=changes),patch.object(m,'load_core',return_value=core) as load:
            if failure and failure!='recovery':
                with self.assertRaises(m.Refused):m.context()
                load.assert_not_called()
            else:
                m.context();load.assert_called_once_with(MAIN)
    def test_stale_source_no_import(self):self.check('source')
    def test_wrong_owner_no_import(self):self.check('actor')
    def test_forced_push_no_import(self):self.check('force')
    def test_superseded_ref_no_import(self):self.check('ref')
    def test_wrong_tree_no_import(self):self.check('tree')
    def test_changed_core_no_import(self):self.check('diff')
    def test_wrong_parent_no_import(self):self.check('parent')
    def test_valid_source_loads_once(self):self.check()

    def test_wrong_suffix_no_import(self):self.check('branch')
    def test_valid_recovery_source_loads_once(self):self.check('recovery')

class EscapedLog(unittest.TestCase):
    def test_raw_capture_not_displayed(self):
        from unittest.mock import patch
        raw=b'\x1b[36mconfiguration\x1b[0m\nexact proof\n'
        def run(args,stdout,stderr,check,timeout):
            self.assertEqual(args,['gh','api','--allow-escape-sequences',f'repos/{m.REPO}/actions/jobs/99/logs'])
            self.assertEqual(stderr,m.subprocess.DEVNULL);self.assertTrue(check);self.assertEqual(timeout,60);stdout.write(raw)
        with patch.object(m.subprocess,'run',run):
            self.assertEqual(m.fetch_job_logs(99),raw.decode())
    def test_oversized_or_empty_log_refused(self):
        from unittest.mock import patch
        for raw in (b'',b'abcd'):
            with patch.object(m,'MAX_JOB_LOG',3),patch.object(m.subprocess,'run',lambda args,stdout,stderr,check,timeout:stdout.write(raw)):
                with self.assertRaises(m.Refused):m.fetch_job_logs(99)
    def test_invalid_job_no_subprocess(self):
        from unittest.mock import patch
        with patch.object(m.subprocess,'run') as run:
            with self.assertRaises(m.Refused):m.fetch_job_logs('99')
            run.assert_not_called()

class ExistingDraftRecovery(unittest.TestCase):
    def raw(self):
        r=marker('verify',m.R2_DRAFT);r['source_tree']=m.R2_TREE;r['release']['source']=m.R2_SOURCE;r['release']['gates']=m.json.dumps(m.R2_GATES);r['release']['allow_hosted_cgroup_blocker']=True
        return r
    def test_exact_r2(self):self.assertEqual(m.validate_branch('refs/heads/'+m.R2_BRANCH,self.raw()),m.R2_BRANCH)
    def test_r2_wrong_source_tree_gate_version_pr_id_or_optin(self):
        for key,value in [('source','a'*40),('gates','{}'),('version','0.3.16'),('pr','111'),('release_id','0'),('allow_hosted_cgroup_blocker',False)]:
            with self.subTest(key=key):
                raw=self.raw();raw['release'][key]=value
                with self.assertRaises(m.Refused):m.validate_branch('refs/heads/'+m.R2_BRANCH,raw)
        raw=self.raw();raw['source_tree']='a'*40
        with self.assertRaises(m.Refused):m.validate_branch('refs/heads/'+m.R2_BRANCH,raw)
    def test_r2_same_draft_phase_proof(self):
        p=self.raw();r=copy.deepcopy(p);r['release']['mode']='stage';self.assertEqual(m.prior_mode_inputs(p,r),'verify')
        r['release']['release_id']='0'
        with self.assertRaises(m.Refused):m.prior_mode_inputs(p,r)
    def test_verify_no_api_mutation_or_upload(self):
        from unittest.mock import Mock
        f=Fake();c=m.BoundPRClient(f,f.core,{'mode':'verify','source':MAIN,'pr':PR,'gates':{'strict':1,'apt':2}},TREE)
        f.api=Mock();f.upload=Mock()
        for method in ('POST','PATCH','DELETE'):
            with self.assertRaises(m.Refused):c.api('releases/99',{},method)
        with self.assertRaises(m.Refused):c.api('releases/99',{},'GET')
        with self.assertRaises(m.Refused):c.upload(99,'x',None)
        f.api.assert_not_called();f.upload.assert_not_called()
        f.api.return_value={'id':99};self.assertEqual(c.api('releases/99'),{'id':99})
        f.api.assert_called_once_with('releases/99',None,'GET')
