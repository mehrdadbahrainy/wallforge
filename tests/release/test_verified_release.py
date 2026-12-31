import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import sys
import signal
import time
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error
import zipfile

spec=importlib.util.spec_from_file_location('release',pathlib.Path(__file__).parents[2]/'ops/release/verified_release.py');r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
SOURCE='a'*40;HEAD='b'*40;TREE='c'*40;CONTROLLER='f'*40;CONTROL_HEAD='e'*40;CONTROL_TREE='1'*40;CONTROL_PR=456;CONTROL_RUN=77; VERSION='0.4.0'; TAG='v'+VERSION

def raw(mode='verify',release_id='0'):
    return dict(mode=mode,version=VERSION,source=SOURCE,controller=SOURCE,controller_pr='0',controller_contract_run='0',pr='123',gates=json.dumps({k:i+1 for i,k in enumerate(r.GATES)}),release_id=release_id,allow_hosted_cgroup_blocker=False)

class Fake:
    def __init__(self,work):
        self.work=work;self.state=None;self.tag=None;self.mutations=[];self.download={};self.pr={'merged':True,'merge_commit_sha':SOURCE,'base':{'ref':'main'},'head':{'sha':HEAD,'repo':{'full_name':r.REPO}}};self.source=SOURCE;self.tree=TREE;self.runs={};self.jobs={};self.prior_attempts={};self.latest_override={};self.extra_commits={};self.trees={};self.blobs={};self.controller_pr=None;self.log='';self.job_logs={};self.commit_links={};self.suites={};self.artifacts=[];self.attest_ok=True
        for key,(path,event,names) in r.GATES.items():
            id=json.loads(raw()['gates'])[key];sha=SOURCE if event=='push' else HEAD
            self.runs[id]=dict(id=id,head_sha=sha,head_repository={'full_name':r.REPO},head_branch='main',event=event,path='.github/workflows/'+path,status='completed',conclusion='success',run_attempt=1,run_started_at='2026-01-01T00:00:00Z',updated_at='2026-01-01T00:00:20Z',pull_requests=[{'number':123,'head':{'sha':HEAD,'repo':{'id':r.REPO_ID}},'base':{'ref':'main','sha':'d'*40,'repo':{'id':r.REPO_ID}}}] if event=='pull_request' else [])
            self.jobs[id]=[dict(id=id*1000+i,run_id=id,run_attempt=1,head_sha=sha,name=n,status='completed',conclusion='success',started_at='2026-01-01T00:00:01Z',completed_at='2026-01-01T00:00:10Z',steps=[]) for i,n in enumerate(sorted(names))]
        tar=work/'fixture.tar.gz'
        with tarfile.open(tar,'w:gz') as t:
            for n,v in [('SOURCE_COMMIT.txt',SOURCE),('VERSION.txt',VERSION)]:
                m=tarfile.TarInfo('./'+n);d=v.encode();m.size=len(d);t.addfile(m,io.BytesIO(d))
        self.tar=tar;self.manifest=(r.hashfile(tar)+f'  wallforge-{TAG}-linux-x64.tar.gz\n').encode();self.add_artifact('wallforge-candidate-unpublished',{'wallforge-'+TAG+'-linux-x64.tar.gz':tar.read_bytes(),'SHA256SUMS.txt':self.manifest})
        for d in r.DISTROS:
            self.add_artifact('native-ubuntu-evidence-'+d,{'native-validated-SHA256SUMS.txt':self.manifest,'storage-native-evidence.txt':b'PASS native storage admin:\nPASS native storage viewer:\nstalled remote not probed\nPASS actual kernel namespace pseudo mount present\nPASS deterministic storage fixture cleanup','native-storage-browser-results.txt':b'PASS actual installed storage browser: stalled remote','native-install-progress.txt':b'[WallForge] DONE final-verification (1s)\nVerified services and exact loopback HTTPS build identity.'})
            self.add_artifact('native-storage-upgrade-evidence-'+d,{'previous-upgrade-SHA256SUMS.txt':self.manifest,'previous-upgrade-result.txt':b'PASS exact released 0.3.15 to candidate 0.4.0 upgrade:','previous-apt-timeout-result.txt':b'PASS actual isolated APT HTTP timeout','previous-reinstall-progress.txt':b'[WallForge] DONE final-verification (1s)','early-storage-native-evidence.txt':b'PASS deterministic storage fixture cleanup'})
    def add_artifact(self,name,members,created='2026-01-01T00:00:05Z'):
        id=len(self.artifacts)+50;p=self.work/(str(id)+'-fixture.zip')
        with zipfile.ZipFile(p,'w') as z:
            for n,b in members.items():z.writestr(n,b)
        run=json.loads(raw()['gates'])['artifact'];self.artifacts.append(dict(id=id,name=name,expired=False,workflow_run={'id':run,'head_sha':SOURCE,'repository_id':r.REPO_ID,'head_repository_id':r.REPO_ID,'head_branch':'main'},created_at=created,updated_at=created,size_in_bytes=p.stat().st_size,digest='sha256:'+r.hashfile(p)));self.download[f'repos/{r.REPO}/actions/artifacts/{id}/zip']=p.read_bytes()
        return self.artifacts[-1]
    def retry_job(self,key,name,first_conclusion='failure'):
        run=json.loads(raw()['gates'])[key];self.runs[run]['conclusion']='success' if first_conclusion=='success' else 'failure'
        first=next(j for j in self.jobs[run] if j['name']==name);first['conclusion']=first_conclusion
        self.prior_attempts[(run,1)]=(copy.deepcopy(self.runs[run]),copy.deepcopy(self.jobs[run]))
        self.runs[run].update(run_attempt=2,run_started_at='2026-01-01T00:00:21Z',updated_at='2026-01-01T00:00:40Z',conclusion='success')
        self.jobs[run]=[dict(j,id=j['id']+100000,run_attempt=2) for j in self.jobs[run]]
        actual=next(j for j in self.jobs[run] if j['name']==name)
        actual.update(conclusion='success',started_at='2026-01-01T00:00:22Z',completed_at='2026-01-01T00:00:35Z')
        return first,actual
    def blob(self,text):
        raw=text.encode();sha=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        self.blobs[sha]={'sha':sha,'encoding':'base64','size':len(raw),'content':base64.b64encode(raw).decode()};return sha
    def install_controller(self):
        self.source=CONTROLLER
        before=[];after=[]
        for path in sorted(r.CONTROLLER_PATHS):
            if path=='.github/workflows/verified-release.yml':
                old='name: fixture\non:\n  workflow_dispatch:\n    inputs:\n'+r.VERIFIED_INPUT_OLD+'jobs:\n  verify:\n    run: python3 ops/release/verified_release.py\n'
                new=old.replace(r.VERIFIED_INPUT_OLD,r.VERIFIED_INPUT_NEW)
            elif path=='.github/workflows/release-contract.yml':
                old='name: fixture\non:\n  pull_request:\n    paths:\n'+r.CONTRACT_TRIGGER_OLD+'  contents: read\njobs:\n  contract:\n    run: python3 -m unittest discover -s tests/release -v\n'
                new=old.replace(r.CONTRACT_TRIGGER_OLD,r.CONTRACT_TRIGGER_NEW)
            else:old=path+' original';new=path+' updated'
            before.append(dict(path=path,mode='100644',type='blob',sha=self.blob(old)))
            after.append(dict(path=path,mode='100644',type='blob',sha=self.blob(new)))
        for path,mode in [('src/WallForge.Api/Program.cs','100644'),('ops/ubuntu/install.sh','100755'),('docs/RELEASE_NOTES_v0.4.0.md','100644'),('docs/INSTALL_v0.4.0.en.md','100644'),('docs/INSTALL_v0.4.0.fa.md','100644')]:
            e=dict(path=path,mode=mode,type='blob',sha=self.blob(path+' unchanged'));before.append(e);after.append(copy.deepcopy(e))
        self.trees[TREE]={'sha':TREE,'truncated':False,'tree':before}
        self.trees[CONTROL_TREE]={'sha':CONTROL_TREE,'truncated':False,'tree':after}
        self.extra_commits[CONTROLLER]={'sha':CONTROLLER,'tree':{'sha':CONTROL_TREE},'parents':[{'sha':SOURCE},{'sha':CONTROL_HEAD}]}
        self.extra_commits[CONTROL_HEAD]={'sha':CONTROL_HEAD,'tree':{'sha':CONTROL_TREE},'parents':[{'sha':SOURCE}]}
        self.controller_pr={'number':CONTROL_PR,'merged':True,'merge_commit_sha':CONTROLLER,'base':{'ref':'main','sha':SOURCE,'repo':{'id':r.REPO_ID,'full_name':r.REPO}},'head':{'sha':CONTROL_HEAD,'repo':{'id':r.REPO_ID,'full_name':r.REPO}}}
        self.runs[CONTROL_RUN]=dict(id=CONTROL_RUN,head_sha=CONTROLLER,head_repository={'full_name':r.REPO},head_branch='main',event='push',path='.github/workflows/release-contract.yml',status='completed',conclusion='success',run_attempt=1,run_started_at='2026-01-01T01:00:00Z',updated_at='2026-01-01T01:00:20Z')
        self.jobs[CONTROL_RUN]=[dict(id=CONTROL_RUN*1000,run_id=CONTROL_RUN,run_attempt=1,head_sha=CONTROLLER,name='contract',status='completed',conclusion='success',started_at='2026-01-01T01:00:01Z',completed_at='2026-01-01T01:00:10Z',steps=[])]
    def install_association_controller(self):
        self.install_controller()
        before={x['path']:x for x in self.trees[TREE]['tree']}
        after={x['path']:x for x in self.trees[CONTROL_TREE]['tree']}
        for path in r.CONTROLLER_PATHS-r.ASSOCIATION_CONTROLLER_PATHS:
            before[path]['sha']=after[path]['sha']
    def install_alternate_association(self):
        repo={'id':r.REPO_ID,'full_name':r.REPO};base='d'*40;synthetic='2'*40
        self.pr.update(number=123,state='closed',created_at='2025-12-31T23:59:00Z',merged_at='2026-01-01T00:01:00Z',
                       base=dict(ref='main',sha=base,repo=repo),head=dict(ref='feature',sha=HEAD,repo=repo))
        self.commit_links[1]=[copy.deepcopy(self.pr)];self.commit_links[2]=[]
        self.extra_commits[synthetic]={'sha':synthetic,'parents':[{'sha':base},{'sha':HEAD}],'tree':{'sha':TREE},'author':{'date':'2025-12-31T23:59:59Z'}}
        for key in ('strict','apt'):
            rid=json.loads(raw()['gates'])[key];sid=rid+100;run=self.runs[rid]
            run.update(pull_requests=[],head_branch='feature',repository=repo,head_repository=repo,
                       created_at='2026-01-01T00:00:00Z',check_suite_id=sid,workflow_id=rid+200)
            self.suites[sid]=dict(id=sid,head_sha=HEAD,after=HEAD,head_branch='feature',repository=repo,
                                 app={'id':15368,'slug':'github-actions'},status='completed',conclusion='success',
                                 created_at='2026-01-01T00:00:00Z',updated_at='2026-01-01T00:00:20Z',pull_requests=[])
            for j in self.jobs[rid]:
                steps=[dict(name='Run actions/checkout@v4',number=2,status='completed',conclusion='success',
                            started_at='2026-01-01T00:00:02Z',completed_at='2026-01-01T00:00:03Z')]
                if key=='strict':steps.append(dict(steps[0],number=3,started_at='2026-01-01T00:00:04Z',completed_at='2026-01-01T00:00:06Z'))
                j['steps']=steps
                primary='206caa9915580b950bff89d134f72b4c2f3197fc' if j['name']=='accepted-baseline-38 native independent samples' else HEAD
                logs=['2026-01-01T00:00:02.0000000Z '+x for x in [
                    '##[group]Run actions/checkout@v4','Syncing repository: '+r.REPO,"Working directory is '/home/runner/work/wallforge/wallforge/source'",
                    '[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin '+primary,
                    '[command]/usr/bin/git checkout --progress --force '+primary,'[command]/usr/bin/git log -1 --format=%H',primary]] if key=='strict' else []
                second='04' if key=='strict' else '02'
                prefix=f'2026-01-01T00:00:{second}.0000000Z '
                root='/home/runner/work/wallforge/wallforge'+('/diagnostic-source' if key=='strict' else '')
                logs.extend(prefix+x for x in [
                    '##[group]Run actions/checkout@v4','Syncing repository: '+r.REPO,"Working directory is '"+root+"'",
                    '##[group]Fetching the repository',
                    '[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +'+synthetic+':refs/remotes/pull/123/merge',
                    'From https://github.com/'+r.REPO,'##[group]Checking out the ref',
                    '[command]/usr/bin/git checkout --progress --force refs/remotes/pull/123/merge',
                    '[command]/usr/bin/git log -1 --format=%H',synthetic,'##[group]Run fixture product tests'])
                self.job_logs[j['id']]='\n'.join(logs)
    def api(self,path,payload=None,method='GET'):
        p=path.removeprefix(f'repos/{r.REPO}/')
        if p=='git/ref/heads/main':return {'object':{'sha':self.source,'type':'commit'}}
        if p.startswith('git/commits/'):
            sha=p.split('/')[2]
            if sha in self.extra_commits:return self.extra_commits[sha]
            return {'sha':sha,'tree':{'sha':self.tree},'parents':[{'sha':'d'*40},{'sha':HEAD}]}
        if p.startswith('git/trees/'):return self.trees[p.split('/')[2].split('?')[0]]
        if p.startswith('git/blobs/'):return self.blobs[p.split('/')[2]]
        if p.startswith('commits/'+HEAD+'/pulls?per_page=2&page='):return self.commit_links.get(int(p[-1]),[])
        if p.startswith('check-suites/'):return self.suites[int(p.split('/')[-1])]
        if p=='pulls/123':return self.pr
        if p==f'pulls/{CONTROL_PR}':return self.controller_pr
        if p.startswith('actions/runs/'):
            parts=p.split('/');id=int(parts[2])
            if '/attempts/' in p:
                attempt=int(parts[4]);detail,jobs=self.prior_attempts.get((id,attempt),(self.runs[id],self.jobs[id]))
                return {'total_count':len(jobs),'jobs':jobs} if '/jobs' in p else detail
            if '/jobs' in p:
                jobs=self.latest_override.get(id,self.jobs[id]);return {'total_count':len(jobs),'jobs':jobs}
            if '/artifacts' in p:return {'total_count':len(self.artifacts),'artifacts':self.artifacts}
            return self.runs[id]
        if p=='releases' and method=='POST':
            self.mutations.append(('create',));self.state=dict(payload,id=99,assets=[],html_url='https://example.invalid');return copy.deepcopy(self.state)
        if p=='releases/99' and method=='PATCH':
            self.mutations.append(('publish',));self.state.update(payload);self.tag=SOURCE;return copy.deepcopy(self.state)
        if p in ('releases/99','releases/latest'):return copy.deepcopy(self.state)
        raise AssertionError(path)
    def get_optional(self,path):return {'object':{'sha':self.tag,'type':'commit'}} if self.tag else None
    def pages(self,path):return [copy.deepcopy(self.state)] if self.state else []
    def binary(self,path,out,size,asset=False):out.write_bytes(self.download[path])
    def attestation(self,path,source):r.require(self.attest_ok and source==SOURCE,'bad attestation')
    def logs(self,id):return self.job_logs.get(id,self.log)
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
    def native_retry(self,first_conclusion='failure'):
        first,actual=self.f.retry_job('artifact','native-ubuntu (24.04)',first_conclusion)
        proof=next(a for a in self.f.artifacts if a['name']=='native-ubuntu-evidence-24.04')
        proof['created_at']=proof['updated_at']='2026-01-01T00:00:30Z'
        failed=self.f.add_artifact(proof['name'],{'failed-log.txt':b'original failed evidence'})
        return first,actual,failed,proof
    def test_failed_duplicate_bound_retained_and_checksum_verified(self):
        first,actual,failed,proof=self.native_retry();q=self.q();assets,body=q.prepare();q.release(assets,body)
        ci=json.loads(assets['CI-GATES.json'].read_text())
        rows=[m for m in ci['artifactProducerProofs'] if m['name']==proof['name']]
        self.assertEqual(len(rows),2)
        original=next(m for m in rows if m['id']==failed['id']);selected=next(m for m in rows if m['id']==proof['id'])
        self.assertEqual((original['producerJobId'],original['producerAttempt'],original['producerConclusion'],original['selectedForRelease']),(first['id'],1,'failure',False))
        self.assertEqual((selected['producerJobId'],selected['producerAttempt'],selected['producerConclusion'],selected['selectedForRelease']),(actual['id'],2,'success',True))
        self.assertEqual(original['zipSha256'],failed['digest'][7:]);self.assertEqual(selected['zipSha256'],proof['digest'][7:])
        self.assertEqual(ci['package']['producerAttempt'],1)
        self.assertEqual(ci['gates']['artifact']['attemptHistory'][0]['conclusion'],'failure')
        self.assertFalse(self.f.mutations)
    def test_two_successful_same_name_artifacts_refuse(self):self.native_retry('success');self.refuse(self.q())
    def test_unbound_artifact_interval_refuses(self):
        first,actual,failed,proof=self.native_retry();failed['created_at']=failed['updated_at']='2026-01-01T00:00:20Z';self.refuse(self.q())
    def test_duplicate_same_producer_refuses(self):
        self.native_retry();self.f.add_artifact('native-ubuntu-evidence-24.04',{'again':b'duplicate'});self.refuse(self.q())
    def test_corrupted_failed_archive_refuses(self):
        first,actual,failed,proof=self.native_retry();self.f.download[f'repos/{r.REPO}/actions/artifacts/{failed["id"]}/zip']=b'corrupt';self.refuse(self.q())
    def test_artifact_wrong_repository_or_branch_refuses(self):
        a=self.f.artifacts[0];a['workflow_run']['head_branch']='feature';self.refuse(self.q())
    def test_unknown_artifact_refuses(self):
        self.f.add_artifact('unspecified-evidence',{'unknown':b'unknown'});self.refuse(self.q())
    def test_inherited_job_fingerprint_mismatch_refuses(self):
        self.native_retry();j=next(j for j in self.f.jobs[6] if j['name']=='package');j['steps']=[{'name':'not original step','conclusion':'success'}];self.refuse(self.q())
    def test_latest_attempt_mismatch_refuses(self):
        self.native_retry();self.f.latest_override[6]=copy.deepcopy(self.f.jobs[6]);self.f.latest_override[6][0]['id']+=1;self.refuse(self.q())
    def test_strict_baseline_original_failure_visible_after_successful_retry(self):
        failed,success=self.f.retry_job('strict','accepted-baseline-38 native independent samples')
        q=self.q();assets,body=q.prepare();ci=json.loads(assets['CI-GATES.json'].read_text())
        history=ci['gates']['strict']['attemptHistory'];self.assertEqual([x['conclusion'] for x in history],['failure','success'])
        jobs=[next(j for j in a['jobs'] if j['name']==failed['name']) for a in history]
        self.assertEqual([(j['producerJobId'],j['conclusion']) for j in jobs],[(failed['id'],'failure'),(success['id'],'success')])
        self.assertFalse(self.f.mutations)
    def optional_retry(self,first_conclusion='failure'):
        name='native-package-transactions (24.04)';artifact='native-package-transactions-evidence-24.04'
        self.f.retry_job('artifact',name,first_conclusion)
        self.f.add_artifact(artifact,{'first.txt':b'prior'})
        self.f.add_artifact(artifact,{'latest.txt':b'latest'},created='2026-01-01T00:00:30Z')
    def test_optional_duplicate_success_refuses(self):self.optional_retry('success');self.refuse(self.q())
    def test_optional_nonfailure_duplicate_refuses(self):self.optional_retry('cancelled');self.refuse(self.q())
    def test_optional_failed_duplicate_retained(self):
        self.optional_retry();q=self.q();assets,_=q.prepare();ci=json.loads(assets['CI-GATES.json'].read_text())
        rows=[m for m in ci['artifactProducerProofs'] if m['name']=='native-package-transactions-evidence-24.04']
        self.assertEqual(len(rows),2);self.assertEqual(sum(m['currentSuccessfulEvidence'] for m in rows),1);self.assertFalse(any(m['selectedForRelease'] for m in rows))
    def test_optional_current_success_missing_refuses(self):
        self.optional_retry();self.f.artifacts.pop();self.refuse(self.q())
    def test_optional_failed_cgroup_only_failure_outputs(self):
        self.f.retry_job('artifact','validate','failure')
        j=next(j for j in self.f.jobs[6] if j['name']=='validate');j['conclusion']='failure';j['steps']=[{'name':r.CGROUP_STEPS['validate'],'conclusion':'failure'}];self.f.runs[6]['conclusion']='failure'
        prior,next_attempt=[self.f.add_artifact('exact-candidate-validation-evidence',{'diagnostic':b'blocked'},created=t) for t in ('2026-01-01T00:00:05Z','2026-01-01T00:00:30Z')]
        self.f.log='##[endgroup]\n'+r.CGROUP+'\n       dmesg(1) may have more information after failed mount system call.\nexited  32\n##[error]Process completed with exit code 1.'
        q=self.q(allow_hosted_cgroup_blocker=True);assets,_=q.prepare();ci=json.loads(assets['CI-GATES.json'].read_text());rows=[m for m in ci['artifactProducerProofs'] if m['name']==prior['name']];self.assertEqual(len(rows),2);self.assertTrue(all(m['producerConclusion']=='failure' and not m['selectedForRelease'] for m in rows))
    def controller_q(self,mode='verify',id='0',**kwargs):
        options=dict(controller=CONTROLLER,controller_pr=str(CONTROL_PR),controller_contract_run=str(CONTROL_RUN));options.update(kwargs);return self.q(mode,id,**options)
    def test_explicit_direct_controller_stage_publish_original_source(self):
        self.f.install_controller();q=self.controller_q('stage');a,b=q.prepare();q.release(a,b)
        ci=json.loads(a['CI-GATES.json'].read_text());proof=ci['releaseController']
        self.assertEqual((ci['mainCommit'],proof['sha'],proof['qualifiedSource'],proof['contractRun']),(SOURCE,CONTROLLER,SOURCE,CONTROL_RUN))
        self.assertEqual({x['path'] for x in proof['changedControlBlobs']},r.CONTROLLER_PATHS)
        self.assertEqual(self.f.state['target_commitish'],SOURCE)
        p=self.controller_q('publish','99');a,b=p.prepare();p.release(a,b)
        self.assertEqual(self.f.tag,SOURCE);self.assertEqual(self.f.source,CONTROLLER)
    def test_association_only_controller_unchanged_workflow_bytes(self):
        self.f.install_association_controller();q=self.controller_q();a,b=q.prepare();q.release(a,b)
        ci=json.loads(a['CI-GATES.json'].read_text());proof=ci['releaseController']
        self.assertEqual(proof['mode'],'direct-association-only-successor')
        self.assertEqual({x['path'] for x in proof['changedControlBlobs']},r.ASSOCIATION_CONTROLLER_PATHS)
        self.assertFalse(self.f.mutations)
    def test_association_controller_wrong_unchanged_template_refuses(self):
        self.f.install_association_controller()
        for sha in (TREE,CONTROL_TREE):
            entry=next(x for x in self.f.trees[sha]['tree'] if x['path']=='.github/workflows/verified-release.yml');entry['sha']=self.f.blob('unexpected old workflow')
        self.refuse(self.controller_q())
    def test_association_controller_extra_path_refuses(self):
        self.f.install_association_controller()
        entry=next(x for x in self.f.trees[CONTROL_TREE]['tree'] if x['path']=='src/WallForge.Api/Program.cs')
        entry['sha']=self.f.blob('different product');self.refuse(self.controller_q())
    def test_association_controller_not_direct_source_successor_refuses(self):
        self.f.install_association_controller();self.f.extra_commits[CONTROLLER]['parents'][0]['sha']='0'*40
        self.refuse(self.controller_q())
    def test_association_controller_workflow_mode_refuses(self):
        self.f.install_association_controller()
        for sha in (TREE,CONTROL_TREE):
            next(x for x in self.f.trees[sha]['tree'] if x['path']=='.github/workflows/verified-release.yml')['mode']='100755'
        self.refuse(self.controller_q())
    def test_exact_alternate_pr_association_receipt(self):
        self.f.install_alternate_association();q=self.q();a,b=q.prepare();q.release(a,b)
        ci=json.loads(a['CI-GATES.json'].read_text())
        for key,count in (('strict',3),('apt',1)):
            p=ci['gates'][key]['prAssociation'];self.assertEqual(p['mode'],'commit-pr-plus-runner-synthetic-merge')
            self.assertEqual(p['syntheticMerge'],'2'*40);self.assertEqual(len(p['producers']),count)
        self.assertFalse(self.f.mutations)
    def test_alternate_association_metadata_refusal_matrix(self):
        cases=[
            ('null run association',lambda f:f.runs[7].update(pull_requests=None)),
            ('wrong nonempty association',lambda f:f.runs[7].update(pull_requests=[{'number':999}])),
            ('ambiguous nonempty association',lambda f:f.runs[7].update(pull_requests=[{},{}])),
            ('missing association',lambda f:f.runs[7].pop('pull_requests')),
            ('unknown commit links',lambda f:f.commit_links.update({1:[]})),
            ('ambiguous commit links',lambda f:f.commit_links[1].append(copy.deepcopy(f.pr))),
            ('truncated commit links',lambda f:f.commit_links.update({2:[copy.deepcopy(f.pr)]})),
            ('wrong commit PR base',lambda f:f.commit_links[1][0]['base'].update(sha='0'*40)),
            ('wrong PR base',lambda f:f.pr['base'].update(sha='0'*40)),
            ('fork run',lambda f:f.runs[7].update(repository={'id':999,'full_name':'fork/repo'})),
            ('wrong suite app',lambda f:f.suites[107]['app'].update(id=999)),
            ('contradictory suite',lambda f:f.suites[107].update(pull_requests=[{'number':999}])),
            ('null suite association',lambda f:f.suites[107].update(pull_requests=None)),
            ('wrong suite branch',lambda f:f.suites[107].update(head_branch='other')),
            ('suite after merge',lambda f:f.suites[107].update(updated_at='2026-01-01T00:02:00Z')),
            ('run after merge',lambda f:f.runs[7].update(updated_at='2026-01-01T00:02:00Z')),
            ('attempt contradiction',lambda f:f.prior_attempts.update({(7,1):(dict(f.runs[7],check_suite_id=888),f.jobs[7])})),
            ('attempt association conflict',lambda f:f.prior_attempts.update({(7,1):(dict(f.runs[7],pull_requests=[{'number':999}]),f.jobs[7])})),
            ('wrong synthetic tree',lambda f:f.extra_commits['2'*40]['tree'].update(sha='0'*40)),
            ('wrong synthetic parent order',lambda f:f.extra_commits['2'*40]['parents'].reverse()),
            ('wrong synthetic time',lambda f:f.extra_commits['2'*40]['author'].update(date='2026-01-01T00:02:00Z')),
        ]
        for label,change in cases:
            with self.subTest(label=label):
                self.f=Fake(self.work);self.f.install_alternate_association();change(self.f);self.refuse(self.q())
    def test_alternate_checkout_refusal_matrix(self):
        cases=[
            ('wrong ref',lambda t:t.replace('pull/123/merge','pull/456/merge')),
            ('wrong output',lambda t:t.replace('\n2026-01-01T00:00:04.0000000Z '+ '2'*40,'\n2026-01-01T00:00:04.0000000Z '+'3'*40)),
            ('wrong order',lambda t:t.replace('##[group]Checking out the ref','##[group]Fetching the repository')),
            ('missing repo anchor',lambda t:t.replace('Syncing repository: '+r.REPO,'other repository')),
            ('wrong checkout path',lambda t:t.replace('/diagnostic-source','/wrong')),
            ('late log timestamp',lambda t:t.replace('00:00:04.','00:00:09.')),
            ('fake later fetch',lambda t:t+'\n2026-01-01T00:00:09.0000000Z [command]/usr/bin/git checkout --progress --force refs/remotes/pull/123/merge'),
            ('duplicate checkout',lambda t:t+'\n2026-01-01T00:00:09.0000000Z ##[group]Run actions/checkout@v4'),
        ]
        for label,change in cases:
            with self.subTest(label=label):
                self.f=Fake(self.work);self.f.install_alternate_association()
                job=self.f.jobs[7][0]['id'];self.f.job_logs[job]=change(self.f.job_logs[job]);self.refuse(self.q())
    def test_alternate_conflicting_producer_merge_sha(self):
        self.f.install_alternate_association();job=self.f.jobs[7][0]['id']
        self.f.job_logs[job]=self.f.job_logs[job].replace('2'*40,'3'*40);self.refuse(self.q())
    def test_alternate_cross_gate_conflicting_synthetic_sha(self):
        self.f.install_alternate_association();j=self.f.jobs[8][0]['id']
        self.f.job_logs[j]=self.f.job_logs[j].replace('2'*40,'3'*40)
        self.f.extra_commits['3'*40]=dict(self.f.extra_commits['2'*40],sha='3'*40)
        self.refuse(self.q())
    def test_controller_product_change_refuses(self):
        self.f.install_controller();entry=next(x for x in self.f.trees[CONTROL_TREE]['tree'] if x['path']=='src/WallForge.Api/Program.cs');entry['sha']=self.f.blob('malicious product change');self.refuse(self.controller_q())
    def test_controller_new_or_deleted_path_refuses(self):
        self.f.install_controller();self.f.trees[CONTROL_TREE]['tree'].append(dict(path='new-file',mode='100644',type='blob',sha=self.f.blob('new')));self.refuse(self.controller_q())
    def test_controller_mode_change_refuses(self):
        self.f.install_controller();entry=next(x for x in self.f.trees[CONTROL_TREE]['tree'] if x['path']=='ops/release/verified_release.py');entry['mode']='100755';self.refuse(self.controller_q())
    def test_controller_truncated_tree_refuses(self):
        self.f.install_controller();self.f.trees[CONTROL_TREE]['truncated']=True;self.refuse(self.controller_q())
    def test_controller_not_direct_successor_refuses(self):
        self.f.install_controller();self.f.extra_commits[CONTROLLER]['parents'][0]['sha']='0'*40;self.refuse(self.controller_q())
    def test_controller_wrong_pr_base_refuses(self):
        self.f.install_controller();self.f.controller_pr['base']['sha']='0'*40;self.refuse(self.controller_q())
    def test_controller_wrong_contract_run_refuses(self):
        self.f.install_controller();self.f.runs[CONTROL_RUN]['event']='pull_request';self.refuse(self.controller_q())
    def test_controller_contract_failed_refuses(self):
        self.f.install_controller();self.f.runs[CONTROL_RUN]['conclusion']='failure';self.refuse(self.controller_q())
    def test_controller_workflow_beyond_fixed_diff_refuses(self):
        self.f.install_controller();entry=next(x for x in self.f.trees[CONTROL_TREE]['tree'] if x['path']=='.github/workflows/verified-release.yml')
        original=base64.b64decode(self.f.blobs[entry['sha']]['content']).decode();entry['sha']=self.f.blob(original.replace('python3 ops/release/verified_release.py','malicious command'));self.refuse(self.controller_q())
    def test_controller_ordinary_requires_zero_and_successor_requires_explicit(self):
        x=raw();x['controller_pr']='123'
        with self.assertRaises(r.Refused):r.parse_input(x)
        x=raw();x['controller']=CONTROLLER
        with self.assertRaises(r.Refused):r.parse_input(x)
    def test_controller_live_main_moved_before_mutation_refuses(self):
        self.f.install_controller();q=self.controller_q('stage');a,b=q.prepare();self.f.source='0'*40
        with self.assertRaises(r.Refused):q.release(a,b)
        self.assertFalse(self.f.mutations)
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


class RawTransport(unittest.TestCase):
    def test_numeric_log_only_uses_flag_and_never_renders_bytes(self):
        hostile=b'\x1b]0;hostile\x07\xc2\x85'
        with mock.patch.object(r,'bounded_log_command',return_value=hostile) as call:
            with mock.patch.dict(os.environ,{'GH_DEBUG':'api','DEBUG':'yes','GH_FORCE_TTY':'1','GH_TOKEN':'test-only'}):
                self.assertEqual(r.GitHub().logs(123),hostile.decode())
            argv,env=call.call_args.args
            self.assertEqual(argv,['gh','api','--allow-escape-sequences',f'repos/{r.REPO}/actions/jobs/123/logs'])
            self.assertEqual(env['GH_TOKEN'],'test-only')
            self.assertTrue(all(k not in env for k in ('GH_DEBUG','DEBUG','GH_FORCE_TTY')))
            for bad in (True,0,-1,'123','123/logs',10**19):
                with self.assertRaises(r.Refused):r.GitHub().logs(bad)
            self.assertEqual(call.call_count,1)
    def test_bounded_subprocess_raw_success_and_sanitized_failure(self):
        env=os.environ.copy()
        raw=r.bounded_log_command([sys.executable,'-c','import sys; sys.stdout.buffer.write(bytes([27,93,0,194,133])); sys.stderr.write("not rendered")'],env)
        self.assertEqual(raw,bytes([27,93,0,194,133]))
        for argv in ([sys.executable,'-c','import sys; sys.stderr.write("SECRET_ESCAPE"); sys.exit(7)'],
                     ['/nonexistent-wallforge-test-cli']):
            with self.assertRaises(r.Refused) as exc:r.bounded_log_command(argv,env)
            self.assertNotIn('SECRET_ESCAPE',str(exc.exception))
        for name,stream in (('MAX_LOG_BYTES','stdout'),('MAX_STDERR_BYTES','stderr')):
            with mock.patch.object(r,name,8):
                with self.assertRaisesRegex(r.Refused,'byte limit'):
                    r.bounded_log_command([sys.executable,'-c',f'import sys; sys.{stream}.write("X"*4096)'],env)
        with mock.patch.object(r,'LOG_TIMEOUT_SECONDS',0.15):
            with self.assertRaisesRegex(r.Refused,'deadline'):
                r.bounded_log_command([sys.executable,'-c','import time; time.sleep(20)'],env)
    def test_cgroup_marker_is_literal_lf_record_not_terminal_control(self):
        good='##[endgroup]\n'+r.CGROUP+'\n       dmesg(1) may have more information after failed mount system call.\nexited  32\n##[error]Process completed with exit code 1.'
        self.assertTrue(r.cgroup_preapp(good,'validate'))
        self.assertTrue(r.cgroup_preapp(good.replace('\n','\r\n'),'validate'))
        self.assertTrue(r.cgroup_preapp('\x1b[31mnormal build message\x1b[0m\n'+good,'validate'))
        for control in ('\x1b','\x9b','\x85','\x0b','\x0c','\u2028','\u2029'):
            self.assertFalse(r.cgroup_preapp(good.replace('##[endgroup]\n','##[endgroup]'+control),'validate'))
            self.assertFalse(r.cgroup_preapp(good.replace(r.CGROUP,control+r.CGROUP),'validate'))
        self.assertFalse(r.cgroup_preapp(good.replace('exited  32','\x1b[31mexited  32\x1b[0m'),'validate'))
    def response(self,data,length=None,encoding=None,status=200):
        response=io.BytesIO(data);response.status=status;response.headers={}
        if length is not None:response.headers['Content-Length']=str(length)
        if encoding is not None:response.headers['Content-Encoding']=encoding
        return response
    def redirect(self,url,status=302):
        return urllib.error.HTTPError('https://api.github.com/fixed',status,'redirect',{'Location':url},io.BytesIO())
    def test_binary_redirect_never_forwards_auth_and_keeps_escape_bytes(self):
        data=bytes([80,75,27,93,0,194,133,255]);path=f'repos/{r.REPO}/actions/artifacts/123/zip'
        with tempfile.TemporaryDirectory() as td, mock.patch.object(r.urllib.request,'build_opener') as builder, mock.patch.dict(os.environ,{'GH_TOKEN':'test-only'}):
            out=pathlib.Path(td)/'bytes';opener=builder.return_value
            opener.open.side_effect=[self.redirect('https://productionresultssa0.blob.core.windows.net/artifact?sig=test-only'),self.response(data,len(data))]
            r.GitHub().binary(path,out,len(data))
            self.assertEqual(out.read_bytes(),data)
            first,second=[x.args[0] for x in opener.open.call_args_list]
            self.assertEqual(first.full_url,'https://api.github.com/'+path)
            self.assertEqual(first.get_header('Authorization'),'Bearer test-only')
            self.assertIsNone(second.get_header('Authorization'));self.assertIsNone(second.get_header('Cookie'));self.assertIsNone(second.get_header('Referer'))
            self.assertEqual(second.full_url,'https://productionresultssa0.blob.core.windows.net/artifact?sig=test-only')
            opener.open.reset_mock();opener.open.side_effect=[self.response(data,len(data))]
            r.GitHub().binary(f'repos/{r.REPO}/releases/assets/456',out,len(data),asset=True)
            self.assertEqual(out.read_bytes(),data)
            self.assertEqual(opener.open.call_args.args[0].get_header('Accept'),'application/octet-stream')
    def test_binary_rejects_bad_endpoint_redirect_length_or_response(self):
        path=f'repos/{r.REPO}/actions/artifacts/123/zip'
        with tempfile.TemporaryDirectory() as td, mock.patch.object(r.urllib.request,'build_opener') as builder, mock.patch.dict(os.environ,{'GH_TOKEN':'test-only'}):
            out=pathlib.Path(td)/'bytes';opener=builder.return_value
            for bad,size in ((path+'?evil=1',1),(path,0),(path,r.MAX_PACKAGE+1),('repos/other/repo/actions/artifacts/123/zip',1)):
                with self.assertRaises(r.Refused):r.GitHub().binary(bad,out,size)
            self.assertEqual(opener.open.call_count,0)
            for url in ('http://release-assets.githubusercontent.com/a','https://evil.test/a','https://arbitraryaccount.blob.core.windows.net/a','https://release-assets.githubusercontent.com.evil.test/a','https://user:secret@release-assets.githubusercontent.com/a','https://release-assets.githubusercontent.com:444/a'):
                opener.open.reset_mock();opener.open.side_effect=[self.redirect(url)]
                with self.assertRaises(r.Refused) as exc:r.GitHub().binary(path,out,1)
                self.assertNotIn(url,str(exc.exception));self.assertEqual(opener.open.call_count,1)
            for response in (self.response(b'x',2),self.response(b'xy'),self.response(b'',1),self.response(b'x',1,'gzip'),self.response(b'x',1,status=206)):
                opener.open.side_effect=[response]
                with self.assertRaises(r.Refused):r.GitHub().binary(path,out,1)
            opener.open.side_effect=[self.redirect('https://release-assets.githubusercontent.com/a?sig=secret'),self.redirect('https://objects.githubusercontent.com/b?sig=secret')]
            with self.assertRaises(r.Refused) as exc:r.GitHub().binary(path,out,1)
            self.assertNotIn('secret',str(exc.exception))

    def test_binary_hard_deadline_interrupts_headers_body_and_final_eof(self):
        class SlowResponse(io.BytesIO):
            def __init__(self,slow_at):
                super().__init__(b'x');self.status=200;self.headers={};self.calls=0;self.slow_at=slow_at
            def read(self,size=-1):
                self.calls+=1
                if self.calls==self.slow_at:time.sleep(10)
                return super().read(size)
        path=f'repos/{r.REPO}/actions/artifacts/123/zip'
        with tempfile.TemporaryDirectory() as td, mock.patch.object(r.urllib.request,'build_opener') as builder, mock.patch.dict(os.environ,{'GH_TOKEN':'test-only'}), mock.patch.object(r,'BINARY_TIMEOUT_SECONDS',0.15):
            out=pathlib.Path(td)/'bytes';opener=builder.return_value
            old=signal.getsignal(signal.SIGALRM)
            def slow_headers(*args,**kwargs):time.sleep(10)
            for effect in (slow_headers,[SlowResponse(1)],[SlowResponse(2)]):
                opener.open.side_effect=effect;start=time.monotonic()
                with self.assertRaisesRegex(r.Refused,'deadline'):
                    r.GitHub().binary(path,out,1)
                self.assertLess(time.monotonic()-start,3)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.0,0.0))
                self.assertEqual(signal.getsignal(signal.SIGALRM),old)
