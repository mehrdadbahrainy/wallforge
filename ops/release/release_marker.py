"""Connector-invoked release marker: execute the exact main verifier, not product code.
Only the three reviewed publication-branch additions are accepted. No release operation
is performed by preflight. Each mutating phase requires its immediately prior hosted
phase to have succeeded with identical qualification inputs and same source.
"""
import copy
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

REPO='mehrdadbahrainy/wallforge'; REPO_ID=1463425823; OWNER_ID=2032026
WORKFLOW='.github/workflows/qualified-release-marker.yml'
WRAPPER='ops/release/release_marker.py'; CORE='ops/release/verified_release.py'
MARKER='release-publication/request.json'; ADDITIONS={WORKFLOW,WRAPPER,MARKER}
MAX_JOB_LOG=32*1024*1024
R2_BRANCH='publication/qualified-v0.3.15-r2'
R2_SOURCE='71727ea059a139055b6d10a7a83e8265eea9f34b'
R2_TREE='c5a584184dd4ec8108c893f871756004d51be663'
R2_DRAFT='502623413'
R2_GATES={'ordinary':52540939400,'coverage':52540939260,'safe':52540939384,'readiness':52540939311,'reboot':52540939432,'artifact':52540939320,'strict':52526570796,'apt':52526570490}

class Refused(RuntimeError):pass

def require(ok,msg):
    if not ok:raise Refused(msg)

def git(*args):return subprocess.check_output(['git',*args])
def exact_sha(s):return isinstance(s,str) and re.fullmatch(r'[0-9a-f]{40}',s) is not None

def fixed_api(path):
    # This fixed read-only bootstrap cannot import or execute request-selected source.
    return json.loads(subprocess.check_output(['gh','api','--method','GET',path]))

def fetch_job_logs(job):
    # Hosted gh explicitly refuses ANSI-bearing raw logs by default. Capture
    # them in a private temporary file for the unchanged strict parser only;
    # never display or execute the bytes, and reject oversized logs.
    require(type(job) is int and job>0,'invalid job ID')
    with tempfile.TemporaryFile() as f:
        subprocess.run(['gh','api','--allow-escape-sequences',f'repos/{REPO}/actions/jobs/{job}/logs'],stdout=f,stderr=subprocess.DEVNULL,check=True,timeout=60)
        require(0<f.tell()<=MAX_JOB_LOG,'job log empty or oversized')
        f.seek(0);return f.read(MAX_JOB_LOG+1).decode(errors='replace')

def load_core(source):
    # Never import a publication branch substitute for the reviewed main verifier.
    p=pathlib.Path(CORE);require(p.read_bytes()==git('show',f'{source}:{CORE}'),'main verifier byte mismatch')
    spec=importlib.util.spec_from_file_location('main_release_verifier',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def marker_inputs(raw,core):
    require(isinstance(raw,dict) and set(raw)=={'source_tree','release'},'invalid marker schema')
    require(exact_sha(raw['source_tree']),'exact source tree required');return core.parse_input(raw['release'])

def change_set(base,head):
    data=git('diff','--name-status','-z',base,head).decode().split('\0');require(data[-1]=='','malformed git diff');data=data[:-1]
    require(len(data)%2==0,'renames/copies prohibited');return {(data[i],data[i+1]) for i in range(0,len(data),2)}

def raw_marker(commit):return json.loads(git('show',f'{commit}:{MARKER}'))

def validate_branch(ref,raw):
    release=raw['release'];base_branch='publication/qualified-v'+release['version']
    branch=ref.removeprefix('refs/heads/')
    require(ref=='refs/heads/'+branch,'wrong publication ref')
    if branch==R2_BRANCH:
        require(raw['source_tree']==R2_TREE and release['source']==R2_SOURCE and release['version']=='0.3.15' and release['pr']=='112' and release['release_id']==R2_DRAFT and release['allow_hosted_cgroup_blocker'] is True and json.loads(release['gates'])==R2_GATES,'r2 must reuse exact qualified source, gates and existing draft')
    else:
        require(branch in (base_branch,base_branch+'-r1'),'wrong publication branch/version')
    return branch

def prior_mode_inputs(previous,current):
    require(previous['source_tree']==current['source_tree'],'source tree changed')
    a=copy.deepcopy(previous['release']);b=copy.deepcopy(current['release']); pa=a.pop('mode');pb=b.pop('mode');pi=a.pop('release_id');bi=b.pop('release_id')
    require(a==b,'qualification inputs changed between phases')
    if pb=='stage':require(pa=='verify' and pi==bi,'stage requires exact verified predecessor and same release ID')
    elif pb=='publish':require(pa=='stage' and isinstance(bi,str) and re.fullmatch(r'[1-9][0-9]{0,18}',bi),'publish requires staged predecessor and numeric ID')
    else:raise Refused('only initial marker may verify')
    return pa

def previous_run(client,parent,branch,phase,release_id):
    path=f'repos/{REPO}/actions/runs?head_sha={parent}&event=push&per_page=100';runs=client.api(path)['workflow_runs'];matches=[r for r in runs if r['head_sha']==parent and r['head_branch']==branch and r['event']=='push' and r['path']==WORKFLOW]
    require(len(matches)==1,'missing or duplicate previous marker run');r=matches[0];require(r['status']=='completed' and r['conclusion']=='success' and r['head_repository']['id']==REPO_ID and r['actor']['id']==OWNER_ID and r['triggering_actor']['id']==OWNER_ID and r['run_attempt']==1,'prior marker not successful')
    jobs=client.api(f'repos/{REPO}/actions/runs/{r["id"]}/jobs?per_page=100')['jobs']; by={j['name']:j for j in jobs};chosen='verify' if phase=='verify' else 'stage-or-publish';other='stage-or-publish' if phase=='verify' else 'verify'
    require(len(jobs)==3 and set(by)=={'preflight',chosen,other} and by['preflight']['conclusion']=='success' and by[chosen]['conclusion']=='success' and by[other]['conclusion']=='skipped','prior phase has unexpected jobs')
    logs=client.logs(by[chosen]['id']);marker=f'PASS exact marker phase {phase}'
    require(sum(line.endswith('Z '+marker) for line in logs.splitlines())==1,'prior marker terminal proof missing')
    if phase=='stage':
        expected=f'PASS exact complete draft left unpublished, numeric release ID {release_id}'
        require(sum(line.endswith('Z '+expected) for line in logs.splitlines())==1,'publish draft ID differs from actual staged release')

def context():
    e=os.environ;event=json.loads(pathlib.Path(e['GITHUB_EVENT_PATH']).read_text());head=e.get('GITHUB_SHA','');ref=e.get('GITHUB_REF','')
    require(e.get('GITHUB_REPOSITORY')==REPO and e.get('GITHUB_REPOSITORY_ID')==str(REPO_ID) and e.get('GITHUB_EVENT_NAME')=='push','wrong repository/event')
    require(e.get('GITHUB_ACTOR_ID')==str(OWNER_ID) and event.get('sender',{}).get('id')==OWNER_ID and event.get('repository',{}).get('id')==REPO_ID,'not repository owner')
    require(exact_sha(head) and event.get('after')==head and event.get('ref')==ref and event.get('deleted') is False and event.get('forced') is False,'untrusted push/ref')
    raw=json.loads(pathlib.Path(MARKER).read_text());require(isinstance(raw,dict) and set(raw)=={'source_tree','release'} and isinstance(raw['release'],dict),'invalid marker schema');source=raw['release'].get('source');version=raw['release'].get('version');mode=raw['release'].get('mode')
    require(exact_sha(source) and exact_sha(raw['source_tree']),'exact source/tree required')
    require(isinstance(version,str) and re.fullmatch(r'(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})',version) and mode in ('verify','stage','publish'),'invalid version/phase')
    # Fetch-depth=0 includes branch ancestry. No network Git mutation or checkout of another branch.
    require(git('rev-parse','HEAD').decode().strip()==head,'checkout differs from event')
    branch=validate_branch(ref,raw)
    main=fixed_api(f'repos/{REPO}/git/ref/heads/main')['object'];require(main['type']=='commit' and main['sha']==source,'main moved')
    current=fixed_api(f'repos/{REPO}/git/ref/heads/{branch}')['object'];require(current['type']=='commit' and current['sha']==head,'superseded publication marker')
    obj=fixed_api(f'repos/{REPO}/git/commits/{source}');require(obj['sha']==source and obj['tree']['sha']==raw['source_tree'],'API main tree mismatch')
    require(git('rev-parse',source+'^{tree}').decode().strip()==raw['source_tree'],'checkout main tree mismatch')
    require(change_set(source,head)=={('A',name) for name in ADDITIONS},'publication branch contains unreviewed paths')
    parents=git('show','-s','--format=%P',head).decode().split();require(len(parents)==1,'marker commit must have one parent');parent=parents[0]
    if mode=='verify':
        require(parent==source and event.get('created') is True and event.get('before')=='0'*40,'verify must create fresh branch from exact main')
    else:
        require(event.get('created') is False and event.get('before')==parent and change_set(parent,head)=={('M',MARKER)},'only marker may advance phase')
        previous=raw_marker(parent);phase=prior_mode_inputs(previous,raw)
    # Only now, after fixed API and local exact source/diff/parent checks, may
    # the immutable main implementation be compared and loaded.
    core=load_core(source);i=marker_inputs(raw,core);client=core.GitHub()
    client.logs=fetch_job_logs
    if mode!='verify':previous_run(client,parent,branch,phase,i['release_id'])
    return core,i,raw,client

def synthetic_checkout_sha(logs,pr):
    # Require actual emitted checkout command and immediate full git log hash,
    # not a user-authored shell echo or a short "HEAD is now" line.
    lines=[re.sub(r'^\d{4}-\d{2}-\d{2}T[^ ]+Z ', '',l) for l in logs.splitlines()]
    target=f'refs/remotes/pull/{pr}/merge';fetch=re.compile(r'^\[command\]/usr/bin/git -c protocol\.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin \+([0-9a-f]{40}):'+re.escape(target)+r'$')
    matches=[(n,m.group(1)) for n,line in enumerate(lines) if (m:=fetch.fullmatch(line))];require(len(matches)==1,'missing or ambiguous PR merge fetch')
    at,sha=matches[0];check=[n for n,line in enumerate(lines) if line==f'[command]/usr/bin/git checkout --progress --force {target}'];require(len(check)==1 and check[0]>at,'missing or ambiguous merge checkout')
    later=[n for n,line in enumerate(lines) if n>check[0] and line=='[command]/usr/bin/git log -1 --format=%H'];require(later and later[0]+1<len(lines) and lines[later[0]+1]==sha,'full checked-out SHA proof missing');return sha

class BoundPRClient:
    """Decorate only PR run metadata with independently derived checkout binding.
    The unchanged main verifier still validates all gate outcomes, exact main/PR,
    native evidence, signed provenance and draft. No caller-provided fallback.
    """
    def __init__(self,delegate,core,i,tree):
        self.d=delegate;self.core=core;self.i=i;self.tree=tree;self.proof={}
        main=self.d.api(f'repos/{REPO}/git/commits/{i["source"]}');p=self.d.api(f'repos/{REPO}/pulls/{i["pr"]}');require(len(main['parents'])==2 and main['tree']['sha']==tree and p['merged'] and p['merge_commit_sha']==i['source'] and p['head']['repo']['id']==REPO_ID and p['base']['repo']['id']==REPO_ID and p['base']['ref']=='main','wrong historical source/PR');self.base=main['parents'][0]['sha'];self.head=p['head']['sha'];require(main['parents'][1]['sha']==self.head,'wrong exact PR merge ancestry')
        self.paths={f'repos/{REPO}/actions/runs/{i["gates"][k]}':k for k in ('strict','apt')}
    def __getattr__(self,name):return getattr(self.d,name)
    def upload(self,id,name,p):
        require(self.i.get('mode')!='verify','verify mode cannot upload')
        return self.d.upload(id,name,p)
    def api(self,path,payload=None,method='GET'):
        require(self.i.get('mode')!='verify' or (method=='GET' and payload is None),'verify mode allows GET only')
        result=self.d.api(path,payload,method)
        if path not in self.paths or method!='GET':return result
        key=self.paths[path];id=self.i['gates'][key]; workflow,event,names=self.core.GATES[key];require(result['id']==id and result['head_sha']==self.head and result['head_repository']['id']==REPO_ID and result['event']==event=='pull_request' and result['path']=='.github/workflows/'+workflow and result['status']=='completed' and result['conclusion']=='success','wrong PR run')
        # Existing API association must agree exactly, never override contradictory metadata.
        association={'number':self.i['pr'],'head':{'sha':self.head,'repo':{'id':REPO_ID}},'base':{'ref':'main','sha':self.base,'repo':{'id':REPO_ID}}}
        actual=result.get('pull_requests');require(isinstance(actual,list) and len(actual)<=1,'missing or ambiguous PR association field')
        if actual:
            a=actual[0];require(a['number']==self.i['pr'] and a['head']['sha']==self.head and a['head']['repo']['id']==REPO_ID and a['base']['ref']=='main' and a['base']['sha']==self.base and a['base']['repo']['id']==REPO_ID,'contradictory PR association')
        jobs=self.d.api(path+'/jobs?per_page=100')['jobs'];require(len(jobs)==len(names) and {j['name'] for j in jobs}==names and all(j['status']=='completed' and j['conclusion']=='success' for j in jobs),'PR jobs missing or unsuccessful')
        proofs=[];shas=set()
        for j in sorted(jobs,key=lambda x:x['name']):
            sha=synthetic_checkout_sha(self.d.logs(j['id']),self.i['pr']);o=self.d.api(f'repos/{REPO}/git/commits/{sha}');require(o['sha']==sha and o['tree']['sha']==self.tree and [p['sha'] for p in o['parents']]==[self.base,self.head],'synthetic merge immutable parent/tree mismatch');shas.add(sha);proofs.append({'jobId':j['id'],'jobName':j['name'],'syntheticCommit':sha})
        require(len(shas)==1,'PR jobs checked out different merge objects');self.proof[key]={'runId':id,'pr':self.i['pr'],'base':self.base,'head':self.head,'tree':self.tree,'jobs':proofs,'method':'actual merge checkout logs + immutable Git commit; GitHub PR association also checked when present'}
        if not actual:result=copy.deepcopy(result);result['pull_requests']=[association]
        return result

def execute(phase):
    core,i,raw,client=context()
    if phase=='preflight':
        with open(os.environ['GITHUB_OUTPUT'],'a') as f:f.write('phase='+i['mode']+'\n')
        print('PASS marker preflight; no release mutation');return
    require(phase==i['mode'],'phase mismatch')
    with tempfile.TemporaryDirectory() as td:
        verified=BoundPRClient(client,core,i,raw['source_tree']);q=core.Qualification(verified,i,pathlib.Path(td),pathlib.Path('docs'));assets,body=q.prepare();require(set(verified.proof)=={'strict','apt'},'missing exact checkout proof')
        # Preserve the independently derived evidence in deterministic release
        # assets. Qualification/run/asset checks remain in exact main core.
        ci=assets['CI-GATES.json'];d=json.loads(ci.read_text());d['prCheckoutProof']=verified.proof;ci.write_text(json.dumps(d,sort_keys=True,indent=2)+'\n');sums=assets['SHA256SUMS.txt'];sums.write_text(''.join(f'{core.hashfile(assets[n])}  {n}\n' for n in sorted(assets) if n!='SHA256SUMS.txt'))
        q.release(assets,body);print('PASS exact marker phase '+phase)
if __name__=='__main__':require(len(sys.argv)==2,'one phase required');execute(sys.argv[1])
