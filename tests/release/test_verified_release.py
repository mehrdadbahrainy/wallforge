import copy
import hashlib
import importlib.util
import io
import json
import pathlib
import tarfile
import tempfile
import unittest
import zipfile

spec=importlib.util.spec_from_file_location('release',pathlib.Path(__file__).parents[2]/'ops/release/verified_release.py');r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
SOURCE='a'*40;HEAD='b'*40;TREE='c'*40; VERSION='0.4.0'; TAG='v'+VERSION

def raw(mode='verify',release_id='0'):
    return dict(mode=mode,version=VERSION,source=SOURCE,pr='123',gates=json.dumps({k:i+1 for i,k in enumerate(r.GATES)}),release_id=release_id,allow_hosted_cgroup_blocker=False)

class Fake:
    def __init__(self,work):
        self.work=work;self.state=None;self.tag=None;self.mutations=[];self.download={};self.pr={'merged':True,'merge_commit_sha':SOURCE,'base':{'ref':'main'},'head':{'sha':HEAD,'repo':{'full_name':r.REPO}}};self.source=SOURCE;self.tree=TREE;self.runs={};self.jobs={};self.log='';self.artifacts=[];self.attest_ok=True
        for key,(path,event,names) in r.GATES.items():
            id=json.loads(raw()['gates'])[key];self.runs[id]=dict(id=id,head_sha=SOURCE if event=='push' else HEAD,head_repository={'full_name':r.REPO},head_branch='main',event=event,path='.github/workflows/'+path,status='completed',conclusion='success',pull_requests=[{'number':123,'head':{'sha':HEAD,'repo':{'id':r.REPO_ID}},'base':{'ref':'main','sha':'d'*40,'repo':{'id':r.REPO_ID}}}] if event=='pull_request' else []);self.jobs[id]=[dict(id=id*1000+i,name=n,status='completed',conclusion='success',steps=[]) for i,n in enumerate(sorted(names))]
        tar=work/'fixture.tar.gz'
        with tarfile.open(tar,'w:gz') as t:
            for n,v in [('SOURCE_COMMIT.txt',SOURCE),('VERSION.txt',VERSION)]:
                m=tarfile.TarInfo('./'+n);d=v.encode();m.size=len(d);t.addfile(m,io.BytesIO(d))
        self.tar=tar;self.manifest=(r.hashfile(tar)+f'  wallforge-{TAG}-linux-x64.tar.gz\n').encode();self.add_artifact('wallforge-candidate-unpublished',{'wallforge-'+TAG+'-linux-x64.tar.gz':tar.read_bytes(),'SHA256SUMS.txt':self.manifest})
        for d in r.DISTROS:
            self.add_artifact('native-ubuntu-evidence-'+d,{'native-validated-SHA256SUMS.txt':self.manifest,'storage-native-evidence.txt':b'PASS native storage admin:\nPASS native storage viewer:\nstalled remote not probed\nPASS actual kernel namespace pseudo mount present\nPASS deterministic storage fixture cleanup','native-storage-browser-results.txt':b'PASS actual installed storage browser: stalled remote','native-install-progress.txt':b'[WallForge] DONE final-verification (1s)\nVerified services and exact loopback HTTPS build identity.'})
            self.add_artifact('native-storage-upgrade-evidence-'+d,{'previous-upgrade-SHA256SUMS.txt':self.manifest,'previous-upgrade-result.txt':b'PASS exact released 0.3.15 to candidate 0.4.0 upgrade:','previous-apt-timeout-result.txt':b'PASS actual isolated APT HTTP timeout','previous-reinstall-progress.txt':b'[WallForge] DONE final-verification (1s)','early-storage-native-evidence.txt':b'PASS deterministic storage fixture cleanup'})
    def add_artifact(self,name,members):
        p=self.work/(name+'-fixture.zip');id=len(self.artifacts)+50
        with zipfile.ZipFile(p,'w') as z:
            for n,b in members.items():z.writestr(n,b)
        run=json.loads(raw()['gates'])['artifact'];self.artifacts.append(dict(id=id,name=name,expired=False,workflow_run={'id':run,'head_sha':SOURCE},size_in_bytes=p.stat().st_size,digest='sha256:'+r.hashfile(p)));self.download[f'repos/{r.REPO}/actions/artifacts/{id}/zip']=p.read_bytes()
    def api(self,path,payload=None,method='GET'):
        p=path.removeprefix(f'repos/{r.REPO}/')
        if p=='git/ref/heads/main':return {'object':{'sha':self.source,'type':'commit'}}
        if p.startswith('git/commits/'):return {'tree':{'sha':self.tree},'parents':[{'sha':'d'*40},{'sha':HEAD}]}
        if p=='pulls/123':return self.pr
        if p.startswith('actions/runs/'):
            id=int(p.split('/')[2]);return {'jobs':self.jobs[id]} if '/jobs' in p else {'artifacts':self.artifacts} if '/artifacts' in p else self.runs[id]
        if p=='releases' and method=='POST':
            self.mutations.append(('create',));self.state=dict(payload,id=99,assets=[],html_url='https://example.invalid');return copy.deepcopy(self.state)
        if p=='releases/99' and method=='PATCH':
            self.mutations.append(('publish',));self.state.update(payload);self.tag=SOURCE;return copy.deepcopy(self.state)
        if p in ('releases/99','releases/latest'):return copy.deepcopy(self.state)
        raise AssertionError(path)
    def get_optional(self,path):return {'object':{'sha':self.tag,'type':'commit'}} if self.tag else None
    def pages(self,path):return [copy.deepcopy(self.state)] if self.state else []
    def binary(self,path,out,asset=False):out.write_bytes(self.download[path])
    def attestation(self,path,source):r.require(self.attest_ok and source==SOURCE,'bad attestation')
    def logs(self,id):return self.log
    def upload(self,id,name,p):
        self.mutations.append(('upload',id,name));aid=len(self.state['assets'])+100;self.state['assets'].append(dict(id=aid,name=name,state='uploaded',size=p.stat().st_size,digest='sha256:'+r.hashfile(p)));self.download[f'repos/{r.REPO}/releases/assets/{aid}']=p.read_bytes()

class Contract(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.work=pathlib.Path(self.tmp.name);self.docs=self.work/'docs';self.docs.mkdir()
        for n in (f'INSTALL_{TAG}.en.md',f'INSTALL_{TAG}.fa.md',f'RELEASE_NOTES_{TAG}.md'):(self.docs/n).write_text(TAG+' fixture')
        self.f=Fake(self.work)
    def tearDown(self):self.tmp.cleanup()
    def q(self,mode='verify',id='0',**kw):
        x=raw(mode,id);x.update(kw);return r.Qualification(self.f,r.parse_input(x),self.work,self.docs)
    def refuse(self,q):
        with self.assertRaises(r.Refused):q.prepare()
        self.assertFalse(self.f.mutations)
    def test_wrong_main(self):self.f.source='e'*40;self.refuse(self.q())
    def test_wrong_pr(self):self.f.pr['merge_commit_sha']='e'*40;self.refuse(self.q())
    def test_wrong_run(self):self.f.runs[1]['head_sha']='e'*40;self.refuse(self.q())
    def test_incomplete_gate(self):self.f.jobs[1][0]['status']='queued';self.refuse(self.q())
    def test_missing_jammy(self):self.f.jobs[6]=[j for j in self.f.jobs[6] if j['name']!='native-ubuntu (22.04)'];self.refuse(self.q())
    def test_wrong_artifact(self):self.f.artifacts[0]['workflow_run']['head_sha']='e'*40;self.refuse(self.q())
    def test_missing_native_evidence(self):self.f.artifacts.pop();self.refuse(self.q())
    def test_wrong_version(self):self.refuse(self.q(version='0.3.16'))
    def test_attestation_refused(self):self.f.attest_ok=False;self.refuse(self.q())
    def test_verified_read_only(self):q=self.q();a,b=q.prepare();q.release(a,b);self.assertEqual(len(a),5);self.assertFalse(self.f.mutations)
    def test_stage_then_publish(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);self.assertTrue(self.f.state['draft']);self.assertEqual(len(self.f.state['assets']),5);self.assertEqual([x[0] for x in self.f.mutations],['create']+['upload']*5)
        p=self.q('publish','99');a,b=p.prepare();p.release(a,b);self.assertFalse(self.f.state['draft']);self.assertEqual(self.f.tag,SOURCE);self.assertEqual(self.f.mutations[-1],('publish',))
    def test_stage_is_idempotent_missing_only(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);count=len(self.f.mutations);q=self.q('stage','99');a,b=q.prepare();q.release(a,b);self.assertEqual(len(self.f.mutations),count)
    def test_no_publish_if_wrong_draft_asset(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);self.f.state['assets'][0]['digest']='sha256:'+'0'*64;count=len(self.f.mutations)
        q=self.q('publish','99');a,b=q.prepare()
        with self.assertRaises(r.Refused):q.release(a,b)
        self.assertEqual(len(self.f.mutations),count);self.assertTrue(self.f.state['draft'])
    def test_no_duplicate_draft(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);count=len(self.f.mutations)
        q=self.q('stage');a,b=q.prepare()
        with self.assertRaises(r.Refused):q.release(a,b)
        self.assertEqual(len(self.f.mutations),count)
    def test_no_publish_incomplete_assets(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);self.f.state['assets'].pop();count=len(self.f.mutations)
        q=self.q('publish','99');a,b=q.prepare()
        with self.assertRaises(r.Refused):q.release(a,b)
        self.assertEqual(len(self.f.mutations),count)
    def test_no_wrong_draft_target(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);self.f.state['target_commitish']='e'*40;count=len(self.f.mutations)
        q=self.q('publish','99');a,b=q.prepare()
        with self.assertRaises(r.Refused):q.release(a,b)
        self.assertEqual(len(self.f.mutations),count)
    def test_no_duplicate_asset(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);self.f.state['assets'].append(copy.deepcopy(self.f.state['assets'][0]));count=len(self.f.mutations)
        q=self.q('publish','99');a,b=q.prepare()
        with self.assertRaises(r.Refused):q.release(a,b)
        self.assertEqual(len(self.f.mutations),count)
    def test_publish_requires_numeric_id(self):
        with self.assertRaises(r.Refused):r.parse_input(raw('publish'))
    def test_no_wrong_draft_name_or_body(self):
        q=self.q('stage');a,b=q.prepare();q.release(a,b);count=len(self.f.mutations)
        for field in ('name','body'):
            original=self.f.state[field];self.f.state[field]='unreviewed content';q=self.q('publish','99');a,b=q.prepare()
            with self.assertRaises(r.Refused):q.release(a,b)
            self.assertEqual(len(self.f.mutations),count);self.f.state[field]=original
    def test_wrong_associated_pr(self):self.f.runs[7]['pull_requests'][0]['number']=456;self.refuse(self.q())
    def test_wrong_associated_base(self):self.f.runs[8]['pull_requests'][0]['base']['sha']='e'*40;self.refuse(self.q())
    def test_missing_pr_association(self):self.f.runs[8]['pull_requests']=[];self.refuse(self.q())
    def test_cgroup_context(self):
        prefix='##[endgroup]\n'+r.CGROUP+'\n';terminal='\n##[error]Process completed with exit code 1.'
        validate=prefix+'       dmesg(1) may have more information after failed mount system call.\nexited  32'+terminal
        writable=prefix+'RuntimeError: Systemd startup failed before WallForge; no isolation weakening attempted'+terminal
        self.assertTrue(r.cgroup_preapp(validate,'validate'));self.assertTrue(r.cgroup_preapp(writable,'writable-docker'))
        for bad in (prefix+'PASS app'+terminal,prefix+'RuntimeError: other error'+terminal,validate.replace('exited  32','exited  1'),writable.replace('##[endgroup]','script')):self.assertFalse(r.cgroup_preapp(bad,'writable-docker' if bad!=validate.replace('exited  32','exited  1') else 'validate'))
    def test_cgroup_exception_requires_explicit_opt_in(self):
        j=next(x for x in self.f.jobs[6] if x['name']=='validate');j['conclusion']='failure';j['steps']=[{'name':r.CGROUP_STEPS['validate'],'conclusion':'failure'}];self.f.runs[6]['conclusion']='failure';self.f.log='##[endgroup]\n'+r.CGROUP+'\n       dmesg(1) may have more information after failed mount system call.\nexited  32\n##[error]Process completed with exit code 1.'
        self.refuse(self.q());self.q(allow_hosted_cgroup_blocker=True).prepare();self.assertFalse(self.f.mutations)
