"""Fail-closed GitHub Actions-only release of previously qualified exact main bytes."""
import base64
import contextlib
import datetime
import hashlib
import http.client
import json
import os
import pathlib
import re
import selectors
import signal
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = 'mehrdadbahrainy/wallforge'
REPO_ID = 1463425823
DISTROS = ('22.04', '24.04')
PACKAGE_WORKFLOW = '.github/workflows/stable-candidate-artifact.yml'
GATES = {
    'ordinary': ('ci.yml', 'push', {'api', 'angular', 'linux-integration', 'Build disposable Docker preview bundle (Linux x64)', 'artifact-validation'}),
    'coverage': ('stable-coverage.yml', 'push', {'api-coverage', 'api-platform-coverage', 'frontend-coverage', 'frontend-browser', 'combined-api-coverage'}),
    'safe': ('safe-apply-regressions.yml', 'push', {'agent-unit', 'api-managed-heap', 'production-browser-memory'}),
    'readiness': ('stable-readiness.yml', 'push', {'network', 'audit'}),
    'reboot': ('stable-reboot-probe.yml', 'push', {f'ubuntu-reboot ({d})' for d in DISTROS}),
    'artifact': ('stable-candidate-artifact.yml', 'push', {'package','attest-main','validate','writable-docker'} | {f'{job} ({d})' for d in DISTROS for job in ('native-ubuntu','native-package-transactions','native-storage-upgrade')}),
    'strict': ('agent-response-allocation-profile.yml', 'pull_request', {'accepted-baseline-38 native independent samples','pooled-response-candidate native independent samples','jammy-candidate native independent samples'}),
    'apt': ('package-transaction-engine.yml', 'pull_request', {'package-engine'}),
}
CGROUP = 'mount: /sys/fs/cgroup: cannot remount cgroup read-write, is write-protected.'
CGROUP_STEPS = {'validate':'Validate actual systemd service inventory in private Docker lab (no host mounts)', 'writable-docker':'Run exact candidate isolated writable Docker launcher and acceptance (no daemon changes)'}
MAX_PACKAGE = 512 * 1024 * 1024
MAX_EVIDENCE = 32 * 1024 * 1024
MAX_ATTEMPTS = 8
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
LOG_TIMEOUT_SECONDS = 60
BINARY_TIMEOUT_SECONDS = 180
MAX_TOTAL_ARTIFACT_BYTES = MAX_PACKAGE + 128 * 1024 * 1024
ARTIFACT_PRODUCERS = {
    'wallforge-candidate-unpublished': 'package',
    'jammy-pam-helper-build-abi': 'package',
    'exact-candidate-validation-evidence': 'validate',
    'writable-docker-evidence': 'writable-docker',
    **{f'{kind}-evidence-{d}':f'{kind} ({d})' for d in DISTROS
       for kind in ('native-ubuntu','native-storage-upgrade','native-package-transactions')},
}
REQUIRED_ARTIFACTS = {'wallforge-candidate-unpublished'} | {
    f'{kind}-evidence-{d}' for d in DISTROS for kind in ('native-ubuntu','native-storage-upgrade')
}
# Fixed, non-configurable exception for ONE separately qualified release-controller merge.
# Every other leaf path, mode, type and blob id must be byte-identical to the qualified source.
CONTROLLER_PATHS = frozenset({
    'ops/release/verified_release.py','tests/release/test_verified_release.py',
    'docs/VERIFIED_RELEASE_PIPELINE.md','.github/workflows/verified-release.yml',
    '.github/workflows/release-contract.yml',
})
ASSOCIATION_CONTROLLER_PATHS = CONTROLLER_PATHS - {'.github/workflows/verified-release.yml','.github/workflows/release-contract.yml'}
# One finite, historical v0.4.0 transport correction; not a general chain.
# Source and intermediate identities were independently qualified/reviewed.
V040_SOURCE='ea507b3759ad1fd4d893611b9b33390392a0a7cc'
V040_SOURCE_TREE='271975d36dcb30e021edba6691cbf1d163018206'
V040_INTERMEDIATE='fcc907f402092dabd6c12e2cb537bef5364c0212'
V040_INTERMEDIATE_TREE='ab122cfc9678f92bdac5b504759a50e27f578b06'
V040_INTERMEDIATE_HEAD='db6f9773c820514d28e120e1f9007fbebc061768'
V040_INTERMEDIATE_PR=121
V040_INTERMEDIATE_CONTRACT=52984870681
V040_FINAL_PR=122
V040_GATES={'ordinary':52868925049,'coverage':52868924570,'safe':52868924759,
            'readiness':52868924656,'reboot':52868924659,'artifact':52868924601,
            'strict':52856251768,'apt':52856251807}

VERIFIED_INPUT_OLD = """      source:
        description: Exact current main merge commit SHA
        required: true
        type: string
      pr:
"""
VERIFIED_INPUT_NEW = """      source:
        description: Exact qualified main merge commit SHA (package source)
        required: true
        type: string
      controller:
        description: Exact live main release-controller SHA (equals source for ordinary release)
        required: true
        type: string
      controller_pr:
        description: Exact merged controller-only PR number or 0 for ordinary release
        required: true
        default: '0'
        type: string
      controller_contract_run:
        description: Exact successful controller-main release-contract run ID or 0 for ordinary release
        required: true
        default: '0'
        type: string
      pr:
"""
CONTRACT_TRIGGER_OLD = """      - 'docs/VERIFIED_RELEASE_PIPELINE.md'
permissions:
"""
CONTRACT_TRIGGER_NEW = """      - 'docs/VERIFIED_RELEASE_PIPELINE.md'
  push:
    branches: [main]
    paths:
      - '.github/workflows/verified-release.yml'
      - '.github/workflows/release-contract.yml'
      - 'ops/release/**'
      - 'tests/release/**'
      - 'docs/VERIFIED_RELEASE_PIPELINE.md'
permissions:
"""



class Refused(RuntimeError): pass

def require(value, message):
    if not value: raise Refused(message)

def cgroup_preapp(logs,name):
    # Logs contain echoed shell script before the endgroup marker. Only actual
    # output between the nearest such marker and terminal error is admissible.
    lines=[re.sub(r'^\d{4}-\d{2}-\d{2}T[^ ]+Z ', '', line) for line in (line.removesuffix('\r') for line in logs.split('\n'))]
    hits=[i for i,line in enumerate(lines) if line==CGROUP]
    if len(hits)!=1:return False
    i=hits[0]; starts=[n for n in range(i) if lines[n]=='##[endgroup]'];ends=[n for n in range(i+1,len(lines)) if lines[n]=='##[error]Process completed with exit code 1.']
    if not starts or not ends:return False
    actual=lines[starts[-1]+1:ends[0]];after=lines[i+1:ends[0]]
    if any(re.search(r'(^PASS\b|/api/health|\"status\":\s*\"ok\"|WallForge installation complete)',line,re.I) for line in actual):return False
    if name=='validate':return after==['       dmesg(1) may have more information after failed mount system call.','exited  32']
    return name=='writable-docker' and after and after[-1]=='RuntimeError: Systemd startup failed before WallForge; no isolation weakening attempted' and not any(line.startswith('##[group]') for line in after)

def timestamp(value):
    require(isinstance(value,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',value),'invalid GitHub UTC timestamp')
    try:datetime.datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ')
    except ValueError:raise Refused('invalid GitHub UTC timestamp')
    return value

def checkout_merge_proof(logs,key,pr,steps,job_name,head):
    # Only the trusted checkout action STEP, before product code starts, can
    # supply evidence. The strict gate's first checkout is the matrix source;
    # its second is diagnostic-source; APT has just one checkout.
    expected=2 if key=='strict' else 1
    checkout=[s for s in steps if s.get('name')=='Run actions/checkout@v4']
    require(len(checkout)==expected and [s.get('number') for s in checkout]==list(range(2,2+expected))
            and all(s.get('status')=='completed' and s.get('conclusion')=='success' for s in checkout),
            'missing/failed exact checkout steps')
    step=checkout[-1];begin=timestamp(step.get('started_at'));end=timestamp(step.get('completed_at'))
    require(begin<=end,'invalid checkout step interval')
    rows=[]
    for line in logs.split('\n'):
        m=re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?Z (.*)',line.removesuffix('\r'))
        if m:rows.append((m[1]+'Z',m[2]))
    runs=[i for i,(_,line) in enumerate(rows) if line.startswith('##[group]Run ')]
    starts=[i for i in runs if rows[i][1]=='##[group]Run actions/checkout@v4']
    require(len(starts)==expected and runs[:expected]==starts,'unexpected checkout log grouping')
    if key=='strict':
        first=rows[starts[0]:starts[1]]
        primary=[line for _,line in first]
        wanted='206caa9915580b950bff89d134f72b4c2f3197fc' if job_name=='accepted-baseline-38 native independent samples' else head
        required=['Syncing repository: '+REPO,"Working directory is '/home/runner/work/wallforge/wallforge/source'",
                  '[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin '+wanted,
                  '[command]/usr/bin/git checkout --progress --force '+wanted,
                  '[command]/usr/bin/git log -1 --format=%H',wanted]
        require(all(primary.count(x)==1 for x in required),'strict matrix source checkout differs')
        positions=[primary.index(x) for x in required]
        require(positions==sorted(positions) and positions[-1]==positions[-2]+1
                and all(timestamp(checkout[0].get('started_at'))<=first[i][0]<=timestamp(checkout[0].get('completed_at')) for i in positions),
                'strict matrix source checkout interval/order differs')
    lo=starts[-1];hi=next((i for i in runs if i>lo),len(rows))
    group=rows[lo:hi];lines=[line for _,line in group]
    target=f'refs/remotes/pull/{pr}/merge'
    expected_dir='/home/runner/work/wallforge/wallforge'+('/diagnostic-source' if key=='strict' else '')
    fetch=r'\[command\]/usr/bin/git -c protocol\.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin \+([0-9a-f]{40}):'+re.escape(target)
    fs=[(i,re.fullmatch(fetch,line)) for i,line in enumerate(lines) if line.startswith('[command]/usr/bin/git -c protocol.version=2 fetch ')]
    cs=[i for i,line in enumerate(lines) if line.startswith('[command]/usr/bin/git checkout ')]
    ls=[i for i,line in enumerate(lines) if line=='[command]/usr/bin/git log -1 --format=%H']
    require(len(fs)==len(cs)==len(ls)==1 and fs[0][1] is not None
            and lines[cs[0]]=='[command]/usr/bin/git checkout --progress --force '+target,
            'missing/ambiguous checkout merge commands')
    fi,m=fs[0];ci=cs[0];li=ls[0];sha=m[1]
    require(fi<ci<li and li+1<len(lines) and lines[li+1]==sha,'checkout merge SHA/order mismatch')
    marker=['Syncing repository: '+REPO,"Working directory is '"+expected_dir+"'",
            '##[group]Fetching the repository','From https://github.com/'+REPO,
            '##[group]Checking out the ref']
    require(all(lines.count(x)==1 for x in marker),'checkout repo/path/group evidence missing')
    mi=[lines.index(x) for x in marker]
    require(0<mi[0]<mi[1]<mi[2]<fi<mi[3]<mi[4]<ci<li,'checkout markers out of order')
    anchors=[0,*mi,fi,ci,li,li+1]
    require(all(begin<=group[i][0]<=end for i in anchors)
            and [group[i][0] for i in sorted(anchors)]==sorted(group[i][0] for i in anchors),
            'checkout evidence outside actual step interval')
    # No later or earlier fake/repeated PR-merge fetch/checkout command is
    # acceptable, even if the primary trusted section was otherwise valid.
    suspicious=[i for i,(_,line) in enumerate(rows) if line.startswith('[command]/usr/bin/git ')
                and 'refs/remotes/pull/' in line and (' fetch ' in line or ' checkout ' in line)]
    require(suspicious==[lo+fi,lo+ci],'conflicting checkout merge anchors')
    return sha

def numbered_page(page,key):
    require(isinstance(page,dict) and isinstance(page.get(key),list) and type(page.get('total_count')) is int
            and page['total_count']==len(page[key])<=100,'missing or truncated '+key+' page')
    return page[key]

def job_fingerprint(j):
    # GitHub copies completed jobs forward into later attempts with new IDs.
    # Actual execution identity is the original interval and exact step record.
    return (j['name'],j['head_sha'],j['status'],j['conclusion'],j.get('started_at'),j.get('completed_at'),
            json.dumps(j.get('steps'),sort_keys=True,separators=(',',':')))

def hashfile(path):
    with path.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

def parse_input(raw):
    require(isinstance(raw, dict) and set(raw)=={'mode','version','source','controller','controller_pr','controller_contract_run','pr','gates','release_id','allow_hosted_cgroup_blocker'}, 'unexpected or missing input')
    mode=raw['mode']; version=raw['version']; source=raw['source'];controller=raw['controller']
    require(mode in ('verify','stage','publish'), 'unknown mode')
    require(isinstance(version,str) and re.fullmatch(r'(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})',version), 'invalid stable version')
    require(isinstance(source,str) and re.fullmatch(r'[0-9a-f]{40}',source), 'exact commit required')
    require(isinstance(controller,str) and re.fullmatch(r'[0-9a-f]{40}',controller),'exact controller commit required')
    for key in ('controller_pr','controller_contract_run'):
        require(isinstance(raw[key],str) and re.fullmatch(r'0|[1-9][0-9]{0,18}',raw[key]),'invalid explicit '+key)
    cp=int(raw['controller_pr']);cg=int(raw['controller_contract_run'])
    require((controller==source and cp==cg==0) or (controller!=source and cp>0 and cg>0),'controller mode must be explicit')
    require(isinstance(raw['pr'],str) and re.fullmatch(r'[1-9][0-9]{0,12}',raw['pr']), 'exact PR required')
    require(isinstance(raw['release_id'],str) and re.fullmatch(r'0|[1-9][0-9]{0,18}',raw['release_id']), 'invalid release ID')
    ids=json.loads(raw['gates']); require(isinstance(ids,dict) and set(ids)==set(GATES), 'all eight exact run IDs required')
    require(all(type(i) is int and i>0 for i in ids.values()) and len(set(ids.values()))==len(ids), 'invalid/duplicate run IDs')
    require(controller==source or (cp!=int(raw['pr']) and cg not in ids.values()),'controller proof overlaps original qualification')
    require(type(raw['allow_hosted_cgroup_blocker']) is bool,'explicit blocker boolean required')
    id=int(raw['release_id']); require(mode!='publish' or id>0,'publish needs previously staged draft ID')
    return dict(mode=mode,version=version,source=source,controller=controller,controller_pr=cp,controller_contract_run=cg,pr=int(raw['pr']),gates=ids,release_id=id,allow_hosted_cgroup_blocker=raw['allow_hosted_cgroup_blocker'])

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl): return None

def bounded_log_command(argv,env):
    # Hosted Linux runner only. Read both pipes concurrently under byte and
    # monotonic wall-time limits; error text is deliberately not surfaced.
    deadline=time.monotonic()+LOG_TIMEOUT_SECONDS
    streams={}
    try:
        with subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    for stream,limit in ((process.stdout,MAX_LOG_BYTES),(process.stderr,MAX_STDERR_BYTES)):
                        streams[stream]=(bytearray(),limit)
                        selector.register(stream,selectors.EVENT_READ)
                    while selector.get_map():
                        remaining=deadline-time.monotonic()
                        require(remaining>0,'log transport deadline exceeded')
                        ready=selector.select(remaining)
                        require(bool(ready),'log transport deadline exceeded')
                        for key,_ in ready:
                            stream=key.fileobj;data=os.read(stream.fileno(),65536)
                            if not data:
                                selector.unregister(stream);continue
                            buf,limit=streams[stream]
                            require(len(buf)+len(data)<=limit,'log transport byte limit exceeded')
                            buf.extend(data)
                require(process.wait(timeout=max(0.001,deadline-time.monotonic()))==0,'log transport failed')
                return bytes(streams[process.stdout][0])
            finally:
                if process.poll() is None:process.kill()
    except (OSError,subprocess.SubprocessError):
        raise Refused('log transport failed') from None


@contextlib.contextmanager
def hard_binary_deadline():
    # The verifier runs in the main thread of a hosted Linux Actions job.
    # An independent timer interrupts even continuous trickling headers/body
    # and final EOF reads, which socket inactivity timeouts alone cannot bound.
    require(signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0),'binary deadline timer already active')
    def expired(_signum,_frame):raise Refused('binary download deadline exceeded')
    previous=signal.signal(signal.SIGALRM,expired)
    try:
        signal.setitimer(signal.ITIMER_REAL,BINARY_TIMEOUT_SECONDS)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,previous)


class GitHub:
    def gh(self,*args,**kw): return subprocess.run(['gh',*args],check=True,**kw)
    def api(self,path,payload=None,method='GET'):
        args=['api','--method',method,path]
        kw={'stdout':subprocess.PIPE}
        if payload is not None: args+=['--input','-'];kw['input']=json.dumps(payload).encode()
        return json.loads(self.gh(*args,**kw).stdout)
    def pages(self,path):
        data=json.loads(self.gh('api','--paginate','--slurp',path,stdout=subprocess.PIPE).stdout)
        return [item for page in data for item in page]
    def public_check_suite(self,sid):
        # Checks:read is deliberately not granted to the release workflow.
        # GitHub documents this dedicated endpoint as public-read without
        # credentials. Direct fixed HTTPS GET, no redirects and no token.
        require(type(sid) is int and 0<sid<10**19,'invalid numeric public check suite')
        url=f'https://api.github.com/repos/{REPO}/check-suites/{sid}'
        opener=urllib.request.build_opener(NoRedirect())
        req=urllib.request.Request(url,headers={'Accept':'application/vnd.github+json',
            'X-GitHub-Api-Version':'2022-11-28','User-Agent':'WallForge release verification'},method='GET')
        with hard_binary_deadline():
            try:
                with opener.open(req,timeout=30) as f:
                    require(f.status==200 and f.headers.get('Content-Encoding') in (None,'identity'),
                            'public check suite response refused')
                    size=f.headers.get('Content-Length')
                    require(size is None or (re.fullmatch(r'[0-9]{1,6}',size) and 0<int(size)<=262144),
                            'public check suite response size invalid')
                    raw=f.read(262145)
                    require(0<len(raw)<=262144 and (size is None or len(raw)==int(size)),
                            'public check suite response truncated/oversize')
                result=json.loads(raw)
                require(isinstance(result,dict),'invalid public check suite JSON')
                return result
            except Refused:raise
            except (urllib.error.URLError,OSError,ValueError,TypeError,http.client.HTTPException):
                raise Refused('public check suite transport failed') from None
    def get_optional(self,path):
        r=subprocess.run(['gh','api',path],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if r.returncode:
            require(b'HTTP 404' in r.stderr,'unexpected lookup failure');return None
        return json.loads(r.stdout)
    def binary(self,path,out,size,asset=False):
        # Raw ZIP/release bytes are not terminal output. Avoid the CLI's terminal
        # escape filter, and never send our API credential to the signed CDN URL.
        expected = (rf'repos/{REPO}/releases/assets/[1-9][0-9]{{0,18}}' if asset else
                    rf'repos/{REPO}/actions/artifacts/[1-9][0-9]{{0,18}}/zip')
        require(isinstance(path,str) and re.fullmatch(expected,path) and type(size) is int and
                0<size<=MAX_PACKAGE,'invalid fixed binary endpoint/size')
        opener=urllib.request.build_opener(NoRedirect())
        request=urllib.request.Request('https://api.github.com/'+path,headers={
            'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/octet-stream' if asset else 'application/vnd.github+json',
            'X-GitHub-Api-Version':'2022-11-28','User-Agent':'WallForge release verification'})
        deadline=time.monotonic()+BINARY_TIMEOUT_SECONDS
        with hard_binary_deadline():
            try:
                try:response=opener.open(request,timeout=30)
                except urllib.error.HTTPError as error:
                    with error:
                        require(error.code==302,'binary API response refused')
                        location=error.headers.get('Location')
                        require(isinstance(location,str) and 0<len(location)<=8192,'invalid signed binary redirect')
                        target=urllib.parse.urlsplit(location)
                        host=target.hostname or ''
                        require(target.scheme=='https' and target.username is None and target.password is None and
                                target.port in (None,443) and not target.fragment and
                                (host in ('release-assets.githubusercontent.com','objects.githubusercontent.com') or
                                 re.fullmatch(r'productionresultssa[0-9]{1,3}\.blob\.core\.windows\.net',host)),
                                'untrusted signed binary redirect host')
                    # The signed URL is used once, WITHOUT Authorization, cookies,
                    # Referer, or automatic redirects; never log it or raw response.
                    response=opener.open(urllib.request.Request(location,headers={
                        'Accept':'application/octet-stream','User-Agent':'WallForge release verification'}),timeout=30)
                with response:
                    require(response.status==200,'binary download response refused')
                    length=response.headers.get('Content-Length')
                    require(length is None or (re.fullmatch(r'[0-9]{1,12}',length) and int(length)==size),'binary length mismatch')
                    require(response.headers.get('Content-Encoding') in (None,'identity'),'unexpected binary encoding')
                    with out.open('wb') as f:
                        remaining=size
                        while remaining:
                            require(time.monotonic()<=deadline,'binary download deadline exceeded')
                            chunk=response.read(min(remaining,65536))
                            require(0<len(chunk)<=remaining,'truncated/invalid binary download')
                            f.write(chunk);remaining-=len(chunk)
                        require(time.monotonic()<=deadline,'binary download deadline exceeded')
                        extra=response.read(1)
                        require(time.monotonic()<=deadline,'binary download deadline exceeded')
                        require(not extra,'oversize binary download')
            except Refused as error:
                raise Refused(str(error)) from None
            except (urllib.error.URLError,OSError,ValueError,TypeError,http.client.HTTPException):
                raise Refused('binary transport failed') from None
    def logs(self,job):
        require(type(job) is int and 0<job<10**19,'invalid numeric log job')
        # The flag is permitted only here: raw bytes are bounded into memory,
        # stderr is independently bounded/discarded, and neither is rendered.
        env={k:v for k,v in os.environ.items() if k not in ('GH_DEBUG','DEBUG','GH_FORCE_TTY')}
        raw=bounded_log_command(['gh','api','--allow-escape-sequences',f'repos/{REPO}/actions/jobs/{job}/logs'],env)
        return raw.decode('utf-8',errors='replace')
    def upload(self,id,name,p):
        require(type(id) is int and id>0 and p.name==name,'invalid numeric draft upload')
        url=f'https://uploads.github.com/repos/{REPO}/releases/{id}/assets?'+urllib.parse.urlencode({'name':name})
        req=urllib.request.Request(url,data=p.read_bytes(),method='POST',headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json','Content-Type':'application/octet-stream','X-GitHub-Api-Version':'2022-11-28'})
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=180) as f:
            require(f.status==201,'asset upload did not return Created');result=json.loads(f.read(65537));require(result['name']==name and result['state']=='uploaded','unexpected asset result')
    def attestation(self,p,source):
        self.gh('attestation','verify',str(p),'--repo',REPO,'--signer-workflow',f'{REPO}/{PACKAGE_WORKFLOW}','--source-digest',source,'--source-ref','refs/heads/main','--deny-self-hosted-runners',stdout=subprocess.DEVNULL)

class Qualification:
    def __init__(self,client,i,work,docs):
        self.c=client;self.i=i;self.work=work;self.docs=docs;self.source=i['source'];self.controller=i['controller'];self.tag='v'+i['version'];self.tar=f'wallforge-{self.tag}-linux-x64.tar.gz';self.actual_jobs={};self.latest_actual={};self.artifact_proofs=[];self.selected_artifacts={};self.controller_proof=None;self.source_commit=None
    def main(self):
        ref=self.c.api(f'repos/{REPO}/git/ref/heads/main')['object'];require(ref['type']=='commit' and ref['sha']==self.controller,'main/controller moved')
        if self.source_commit is None:
            source=self.c.api(f'repos/{REPO}/git/commits/{self.source}')
            require(source.get('sha')==self.source,'qualified source commit mismatch')
            if self.controller==self.source:
                self.controller_proof={'mode':'same-qualified-source','sha':self.source,'tree':source['tree']['sha']}
            else:self.controller_proof=self.verify_controller(source)
            self.source_commit=source
        return self.source_commit
    def leaf_tree(self,sha):
        require(isinstance(sha,str) and re.fullmatch(r'[0-9a-f]{40}',sha),'invalid tree SHA')
        t=self.c.api(f'repos/{REPO}/git/trees/{sha}?recursive=1');require(t.get('sha')==sha and t.get('truncated') is False and isinstance(t.get('tree'),list) and 0<len(t['tree'])<=10000,'unavailable/truncated controller tree')
        files={};seen=set()
        for e in t['tree']:
            path=e.get('path');mode=e.get('mode');kind=e.get('type');oid=e.get('sha')
            require(isinstance(path,str) and path and len(path)<=4096 and not path.startswith('/') and all(p not in ('','.','..') for p in path.split('/')) and not any(ord(c)<32 or ord(c)==127 for c in path) and path not in seen,'invalid/duplicate controller tree path')
            seen.add(path);require(isinstance(oid,str) and re.fullmatch(r'[0-9a-f]{40}',oid),'invalid tree entry object')
            require((kind=='tree' and mode=='040000') or (kind=='blob' and mode in ('100644','100755','120000')) or (kind=='commit' and mode=='160000'),'invalid tree entry type/mode')
            if kind!='tree':files[path]=(mode,kind,oid)
        return files
    def blob(self,sha):
        b=self.c.api(f'repos/{REPO}/git/blobs/{sha}')
        require(b.get('sha')==sha and b.get('encoding')=='base64' and type(b.get('size')) is int and 0<b['size']<=65536 and isinstance(b.get('content'),str) and len(b['content'])<=100000,'invalid controller workflow blob')
        try:raw=base64.b64decode(b['content'].replace('\n',''),validate=True);text=raw.decode('utf-8')
        except (ValueError,UnicodeError):raise Refused('invalid controller workflow bytes')
        require(len(raw)==b['size'] and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==sha,'controller workflow blob bytes differ')
        return text

    def verify_controller(self,source):
        controller=self.c.api(f'repos/{REPO}/git/commits/{self.controller}')
        require(controller.get('sha')==self.controller and len(controller.get('parents',[]))==2,
                'controller is not a two-parent merge')
        if controller['parents'][0]['sha']==self.source:
            return self.verify_controller_hop(source,controller,self.i['controller_pr'],self.i['controller_contract_run'])
        # This one-off path is bound to the exact original qualified release
        # and already reviewed first hop. Any other predecessor, third hop,
        # version, product PR, gate IDs or final controller PR is refused.
        require(self.source==V040_SOURCE and source['tree']['sha']==V040_SOURCE_TREE
                and self.i['version']=='0.4.0' and self.i['pr']==120 and self.i['gates']==V040_GATES
                and self.i['allow_hosted_cgroup_blocker'] is True
                and controller['parents'][0]['sha']==V040_INTERMEDIATE
                and self.i['controller_pr']==V040_FINAL_PR and self.i['controller_contract_run']!=V040_INTERMEDIATE_CONTRACT,
                'controller is not the fixed v0.4.0 transport successor')
        middle=self.c.api(f'repos/{REPO}/git/commits/{V040_INTERMEDIATE}')
        require(middle.get('sha')==V040_INTERMEDIATE and middle['tree']['sha']==V040_INTERMEDIATE_TREE
                and [x.get('sha') for x in middle.get('parents',[])]==[V040_SOURCE,V040_INTERMEDIATE_HEAD],
                'fixed intermediate controller identity differs')
        first=self.verify_controller_hop(source,middle,V040_INTERMEDIATE_PR,V040_INTERMEDIATE_CONTRACT,association_required=True)
        second=self.verify_controller_hop(middle,controller,self.i['controller_pr'],self.i['controller_contract_run'],association_required=True)
        changed,before,after=self.controller_changes(source,controller)
        require(changed==ASSOCIATION_CONTROLLER_PATHS,'fixed transport successor changed unexpected source bytes')
        return second|{'mode':'fixed-v040-two-hop-transport-successor','qualifiedSource':self.source,
                'qualifiedSourceTree':source['tree']['sha'],'hops':[first,second],
                'changedControlBlobs':[{'path':p,'mode':'100644','sourceBlob':before[p][2],'controllerBlob':after[p][2]} for p in sorted(changed)]}

    def controller_changes(self,source,controller):
        before=self.leaf_tree(source['tree']['sha']);after=self.leaf_tree(controller['tree']['sha'])
        require(set(before)==set(after),'controller added/deleted/renamed leaf path')
        changed={p for p in before if before[p]!=after[p]}
        for path in changed:
            require(before[path][:2]==after[path][:2]==('100644','blob') and before[path][2]!=after[path][2],'controller changed path mode/type or not bytes')
        return changed,before,after

    def verify_controller_hop(self,source,controller,number,run_id,association_required=False):
        source_sha=source['sha'];target=controller['sha']
        require(len(controller.get('parents',[]))==2 and controller['parents'][0]['sha']==source_sha,
                'controller is not one direct merge successor')
        head=controller['parents'][1]['sha'];pr=self.c.api(f'repos/{REPO}/pulls/{number}')
        require(pr.get('number')==number and pr.get('merged') is True and pr.get('merge_commit_sha')==target
                and pr['base']['ref']=='main' and pr['base']['sha']==source_sha
                and pr['base']['repo']['id']==REPO_ID and pr['base']['repo']['full_name']==REPO
                and pr['head']['sha']==head and pr['head']['repo']['id']==REPO_ID and pr['head']['repo']['full_name']==REPO,
                'controller PR ancestry/repository mismatch')
        head_commit=self.c.api(f'repos/{REPO}/git/commits/{head}')
        require(head_commit.get('sha')==head and head_commit['tree']['sha']==controller['tree']['sha'],'controller PR/main tree mismatch')
        changed,before,after=self.controller_changes(source,controller)
        require(changed in (CONTROLLER_PATHS,ASSOCIATION_CONTROLLER_PATHS) and
                (not association_required or changed==ASSOCIATION_CONTROLLER_PATHS),'controller changed unexpected or missing path')
        association_only=changed==ASSOCIATION_CONTROLLER_PATHS
        for path,old,new in (('.github/workflows/verified-release.yml',VERIFIED_INPUT_OLD,VERIFIED_INPUT_NEW),
                             ('.github/workflows/release-contract.yml',CONTRACT_TRIGGER_OLD,CONTRACT_TRIGGER_NEW)):
            old_text=self.blob(before[path][2]);new_text=self.blob(after[path][2])
            if association_only:
                require(before[path]==after[path] and before[path][:2]==('100644','blob') and old_text==new_text and old_text.count(new)==1,
                        'association controller workflows not unchanged current templates: '+path)
            else:require(old_text.count(old)==1 and new_text==old_text.replace(old,new,1),'controller workflow changed beyond fixed input/trigger-only diff: '+path)
        run=self.c.api(f'repos/{REPO}/actions/runs/{run_id}')
        require(run.get('id')==run_id and run.get('head_sha')==target and run.get('head_repository',{}).get('full_name')==REPO
                and run.get('event')=='push' and run.get('head_branch')=='main' and run.get('path')=='.github/workflows/release-contract.yml'
                and run.get('status')=='completed' and run.get('conclusion')=='success','wrong or failed controller-main contract run')
        jobs,history=self.attempt_jobs(run,'controller-contract',target,{'contract'})
        require(jobs['contract']['conclusion']=='success','controller contract job failed')
        return {'mode':'direct-association-only-successor' if association_only else 'direct-control-only-successor','sha':target,'tree':controller['tree']['sha'],'pr':number,'prHead':head,
                'qualifiedSource':source_sha,'qualifiedSourceTree':source['tree']['sha'],
                'changedControlBlobs':[{'path':p,'mode':'100644','sourceBlob':before[p][2],'controllerBlob':after[p][2]} for p in sorted(changed)],
                'contractRun':run_id,'contractJob':jobs['contract']['id'],'contractAttemptHistory':history}
    def lineage(self):
        main=self.main(); p=self.c.api(f'repos/{REPO}/pulls/{self.i["pr"]}');require(p['merged'] and p['merge_commit_sha']==self.source and p['base']['ref']=='main' and p['head']['repo']['full_name']==REPO,'merged PR mismatch')
        head=p['head']['sha'];require(len(main['parents'])==2 and main['parents'][1]['sha']==head,'ancestry not exact merge')
        require(self.c.api(f'repos/{REPO}/git/commits/{head}')['tree']['sha']==main['tree']['sha'],'PR/main tree mismatch')
        self.qualification_pr=p
        return head,main['tree']['sha'],main['parents'][0]['sha']
    def attempt_jobs(self,run,key,expected,names):
        run_id=run['id'];attempt=run.get('run_attempt')
        require(type(attempt) is int and 1<=attempt<=MAX_ATTEMPTS,'invalid/excessive run attempts: '+key)
        actual={};seen_ids=set();history=[];previous_end=None;attempt_details=[]
        for n in range(1,attempt+1):
            path=f'repos/{REPO}/actions/runs/{run_id}/attempts/{n}'
            detail=self.c.api(path)
            require(detail.get('id')==run_id and detail.get('run_attempt')==n and detail.get('head_sha')==expected
                    and detail.get('event')==run['event'] and detail.get('path')==run['path']
                    and detail.get('head_repository',{}).get('full_name')==REPO and detail.get('status')=='completed',
                    'attempt identity mismatch: '+key)
            attempt_details.append(detail)
            start=timestamp(detail.get('run_started_at'));end=timestamp(detail.get('updated_at'))
            require(start<=end and (previous_end is None or previous_end<=start),'overlapping or reversed attempt interval: '+key)
            previous_end=end
            records=numbered_page(self.c.api(path+'/jobs?per_page=100'),'jobs')
            require(len(records)==len(names) and {j.get('name') for j in records}==names,'wrong or incomplete attempt jobs: '+key)
            by={j['name']:j for j in records};latest_actual={};entries=[]
            for name in sorted(names):
                j=by[name];job_id=j.get('id');conclusion=j.get('conclusion')
                require(type(job_id) is int and job_id>0 and job_id not in seen_ids and j.get('run_id')==run_id
                        and j.get('run_attempt')==n and j.get('head_sha')==expected and j.get('status')=='completed'
                        and conclusion in ('success','failure','cancelled','skipped','timed_out','neutral','action_required','stale','startup_failure')
                        and isinstance(j.get('steps'),list),'invalid attempt job: '+name)
                seen_ids.add(job_id)
                js=timestamp(j.get('started_at'));je=timestamp(j.get('completed_at'))
                require(js<=je and je<=end,'invalid job interval: '+name)
                fingerprint=job_fingerprint(j)
                if js<start:
                    # Inherited/copied row must match exactly one earlier actual execution
                    # with an interval wholly before this attempt. Never infer from name alone.
                    candidates=[p for p in actual.values() if p['fingerprint']==fingerprint and p['completedAt']<=start]
                    require(len(candidates)==1,'ambiguous or missing inherited producer: '+name)
                    producer=candidates[0]
                else:
                    require(not any(p['fingerprint']==fingerprint for p in actual.values()),'duplicate actual execution identity: '+name)
                    producer={'jobId':job_id,'jobName':name,'attempt':n,'conclusion':conclusion,'startedAt':js,
                              'completedAt':je,'fingerprint':fingerprint,'steps':j['steps']}
                    actual[job_id]=producer
                latest_actual[name]=producer
                entries.append({'id':job_id,'name':name,'conclusion':conclusion,'startedAt':js,'completedAt':je,
                                'producerJobId':producer['jobId'],'producerAttempt':producer['attempt']})
            history.append({'attempt':n,'conclusion':detail.get('conclusion'),'startedAt':start,'completedAt':end,'jobs':entries})
        latest=numbered_page(self.c.api(f'repos/{REPO}/actions/runs/{run_id}/jobs?per_page=100'),'jobs')
        require(len(latest)==len(names) and {j.get('name') for j in latest}==names,'wrong or incomplete latest gate jobs: '+key)
        latest_by={j['name']:j for j in latest}
        require(all(latest_by[name].get('id')==by[name]['id'] and latest_by[name].get('run_attempt')==attempt
                    and job_fingerprint(latest_by[name])==job_fingerprint(by[name]) for name in names),'latest/attempt jobs disagree: '+key)
        require(history[-1]['conclusion']==run.get('conclusion'),'latest attempt/run conclusion mismatch: '+key)
        self.actual_jobs[key]=actual;self.latest_actual[key]=latest_actual;self.attempt_details=attempt_details
        return latest_by,history

    def exact_pr_association(self,associated,head,base):
        require(isinstance(associated,list) and len(associated)==1 and isinstance(associated[0],dict),
                'missing/ambiguous PR-run association')
        a=associated[0]
        require(a.get('number')==self.i['pr'] and a.get('head',{}).get('sha')==head
                and a.get('head',{}).get('repo',{}).get('id')==REPO_ID
                and a.get('base',{}).get('ref')=='main' and a.get('base',{}).get('sha')==base
                and a.get('base',{}).get('repo',{}).get('id')==REPO_ID,'wrong PR run ancestry')
    def alternate_pr_association(self,key,run,head,base):
        # The API can drop associations for a merged/deleted head branch.
        # This is not a waiver: bind the same exact PR using independent
        # current commit association + historical runner checkout proof.
        p=self.qualification_pr
        branch=p.get('head',{}).get('ref')
        def repo_id(value):
            return isinstance(value,dict) and value.get('id')==REPO_ID and value.get('full_name')==REPO
        require(isinstance(branch,str) and branch and len(branch)<=255 and branch!='main'
                and p.get('number')==self.i['pr'] and p.get('merged') is True and p.get('state')=='closed'
                and p.get('merge_commit_sha')==self.source
                and p.get('head',{}).get('sha')==head and repo_id(p.get('head',{}).get('repo'))
                and p.get('base',{}).get('ref')=='main' and p.get('base',{}).get('sha')==base
                and repo_id(p.get('base',{}).get('repo'))
                and run.get('head_branch')==branch and repo_id(run.get('repository')) and repo_id(run.get('head_repository')),
                'alternate PR identity/branch/repository mismatch')
        created=timestamp(p.get('created_at'));merged=timestamp(p.get('merged_at'));rc=timestamp(run.get('created_at'))
        require(created<=rc<merged,'PR run not created before merge')
        # A page size of two is sufficient to detect ambiguity; demand the
        # second page empty as well, so unexpected/truncated results fail closed.
        path=f'repos/{REPO}/commits/{head}/pulls?per_page=2&page='
        links=self.c.api(path+'1')
        require(isinstance(links,list) and len(links)==1 and self.c.api(path+'2')==[],
                'unknown/ambiguous commit PR association')
        linked=links[0]
        require(isinstance(linked,dict) and linked.get('number')==self.i['pr'] and linked.get('state')=='closed'
                and linked.get('merge_commit_sha')==self.source and linked.get('merged_at')==merged
                and linked.get('head',{}).get('sha')==head and linked.get('head',{}).get('ref')==branch
                and linked.get('base',{}).get('sha')==base and linked.get('base',{}).get('ref')=='main'
                and repo_id(linked.get('head',{}).get('repo')) and repo_id(linked.get('base',{}).get('repo')),
                'commit PR association differs')
        sid=run.get('check_suite_id')
        require(type(sid) is int and 0<sid<10**19,'missing exact PR check suite')
        suite=self.c.public_check_suite(sid)
        require(suite.get('id')==sid and suite.get('head_sha')==head and suite.get('after')==head
                and suite.get('head_branch')==branch and repo_id(suite.get('repository')) and suite['repository'].get('private') is False
                and suite.get('app',{}).get('id')==15368 and suite.get('app',{}).get('slug')=='github-actions'
                and suite.get('status')=='completed' and suite.get('conclusion')==run.get('conclusion')
                and timestamp(suite.get('created_at'))==rc
                and rc<=timestamp(suite.get('updated_at'))<merged,'check suite identity/timing mismatch')
        for detail in [suite,*self.attempt_details]:
            assoc=detail.get('pull_requests')
            if assoc!=[]:self.exact_pr_association(assoc,head,base)
        for detail in self.attempt_details:
            require(detail.get('check_suite_id')==sid and detail.get('workflow_id')==run.get('workflow_id')
                    and detail.get('head_branch')==branch and repo_id(detail.get('repository')) and repo_id(detail.get('head_repository'))
                    and timestamp(detail.get('created_at'))==rc
                    and rc<=timestamp(detail.get('run_started_at'))<=timestamp(detail.get('updated_at'))<merged,
                    'PR attempt identity/timing mismatch')
        require(rc<=timestamp(run.get('run_started_at'))<=timestamp(run.get('updated_at'))<merged,
                'PR run finished after merge')
        producers=[]
        for job in sorted(self.actual_jobs[key].values(),key=lambda j:j['jobId']):
            require(rc<=job['startedAt']<=job['completedAt']<merged,'PR producer outside original lifetime')
            sha=checkout_merge_proof(self.c.logs(job['jobId']),key,self.i['pr'],job['steps'],job['jobName'],head)
            producers.append({'jobId':job['jobId'],'attempt':job['attempt'],'syntheticMerge':sha})
        require(producers and len({j['syntheticMerge'] for j in producers})==1,'conflicting synthetic merge checkout evidence')
        sha=producers[0]['syntheticMerge']
        synthetic=self.c.api(f'repos/{REPO}/git/commits/{sha}')
        require(synthetic.get('sha')==sha and [x.get('sha') for x in synthetic.get('parents',[])]==[base,head]
                and synthetic.get('tree',{}).get('sha')==self.source_commit['tree']['sha']
                and created<=timestamp(synthetic.get('author',{}).get('date'))<=rc,
                'synthetic merge commit parent/tree/timing mismatch')
        require(getattr(self,'synthetic_merge',sha)==sha,'PR gates disagree on synthetic merge')
        self.synthetic_merge=sha
        return {'mode':'commit-pr-plus-runner-synthetic-merge','pr':self.i['pr'],'run':run['id'],'suite':sid,
                'syntheticMerge':sha,'base':base,'head':head,'tree':synthetic['tree']['sha'],'producers':producers}

    def outcomes(self,head,base):
        result={}
        for key,(path,event,names) in GATES.items():
            id=self.i['gates'][key]; r=self.c.api(f'repos/{REPO}/actions/runs/{id}');expected=self.source if event=='push' else head
            require(r['id']==id and r['head_sha']==expected and r['head_repository']['full_name']==REPO and r['event']==event and r['path']=='.github/workflows/'+path and r['status']=='completed','wrong or incomplete run: '+key)
            association=None
            if event=='push':require(r['head_branch']=='main','wrong push branch')
            elif r.get('pull_requests')!=[]:self.exact_pr_association(r.get('pull_requests'),head,base)
            by,history=self.attempt_jobs(r,key,expected,names)
            if event=='pull_request':
                association=self.alternate_pr_association(key,r,head,base) if r.get('pull_requests')==[] else {'mode':'run-pr-association','pr':self.i['pr']}
            evidence=[];blocked=False
            for name in sorted(names):
                j=by[name];require(j['status']=='completed','incomplete job: '+name);status=j['conclusion'];producer=self.latest_actual[key][name];item={'id':j['id'],'name':name,'conclusion':status,'producerJobId':producer['jobId'],'producerAttempt':producer['attempt']}
                if status!='success':
                    require(key=='artifact' and name in CGROUP_STEPS and status=='failure' and self.i['allow_hosted_cgroup_blocker'],'failed mandatory job: '+name)
                    failure=[s['name'] for s in j['steps'] if s['conclusion']=='failure'];require(failure==[CGROUP_STEPS[name]],'unexpected failing step')
                    logs=self.c.logs(producer['jobId']);require(cgroup_preapp(logs,name),'exact cgroup pre-app evidence missing')
                    item['limitation']='Explicitly acknowledged hosted cgroup startup blocker before application under private systemd lab; not a pass.';blocked=True
                evidence.append(item)
            require(r['conclusion']==('failure' if blocked else 'success'),'run conclusion mismatch')
            result[key]={'id':id,'source':expected,'event':event,'conclusion':r['conclusion'],'jobs':evidence,'attemptHistory':history}
            if association is not None:result[key]['prAssociation']=association
        return result
    def bind_artifacts(self):
        run=self.i['gates']['artifact'];actual=self.actual_jobs['artifact'];latest=self.latest_actual['artifact']
        items=numbered_page(self.c.api(f'repos/{REPO}/actions/runs/{run}/artifacts?per_page=100'),'artifacts')
        require(bool(items),'artifact run contains no evidence')
        total=0;ids=set();pairs=set();by_name={}
        for a in items:
            aid=a.get('id');name=a.get('name');wr=a.get('workflow_run',{});size=a.get('size_in_bytes')
            require(type(aid) is int and aid>0 and aid not in ids and name in ARTIFACT_PRODUCERS,'unknown/duplicate artifact identity')
            ids.add(aid);limit=MAX_PACKAGE if name=='wallforge-candidate-unpublished' else MAX_EVIDENCE
            require(a.get('expired') is False and wr.get('head_sha')==self.source and wr.get('id')==run
                    and wr.get('repository_id')==REPO_ID and wr.get('head_repository_id')==REPO_ID and wr.get('head_branch')=='main'
                    and type(size) is int and 0<size<=limit and re.fullmatch(r'sha256:[0-9a-f]{64}',a.get('digest','')),
                    'artifact identity/size/digest mismatch: '+name)
            total+=size;require(total<=MAX_TOTAL_ARTIFACT_BYTES,'total artifact download bound exceeded')
            created=timestamp(a.get('created_at'));updated=timestamp(a.get('updated_at'));require(created<=updated,'artifact interval reversed')
            matches=[p for p in actual.values() if p['jobName']==ARTIFACT_PRODUCERS[name]
                     and p['startedAt']<=created<=updated<=p['completedAt']]
            require(len(matches)==1,'ambiguous or unbound artifact producer: '+name)
            p=matches[0];pair=(name,p['jobId'])
            require(pair not in pairs,'multiple same-name artifacts from one producer: '+name);pairs.add(pair)
            proof={'id':aid,'name':name,'zipSha256':a['digest'][7:],'sizeBytes':size,'createdAt':created,'updatedAt':updated,
                   'producerJobId':p['jobId'],'producerJobName':p['jobName'],'producerAttempt':p['attempt'],
                   'producerConclusion':p['conclusion']}
            by_name.setdefault(name,[]).append(proof)
        for name in sorted(set(by_name) | REQUIRED_ARTIFACTS):
            group=by_name.get(name,[]);success=[m for m in group if m['producerConclusion']=='success'];producer=latest[ARTIFACT_PRODUCERS[name]]
            if name in REQUIRED_ARTIFACTS or producer['conclusion']=='success':
                require(len(success)==1 and success[0]['producerJobId']==producer['jobId'],
                        'missing, duplicated or noncurrent successful artifact: '+name)
                require(all(m['producerConclusion']=='failure' for m in group if m is not success[0]),
                        'nonselected artifact is not explicitly from a failed producer: '+name)
                success[0]['currentSuccessfulEvidence']=True
                if name in REQUIRED_ARTIFACTS:self.selected_artifacts[name]=success[0]
            else:
                require(producer['jobName'] in CGROUP_STEPS and producer['conclusion']=='failure'
                        and all(m['producerConclusion']=='failure' for m in group),
                        'optional evidence is not exclusively from admitted failed producers: '+name)
        self.artifact_proofs=sorted([m for group in by_name.values() for m in group],key=lambda m:(m['name'],m['producerAttempt'],m['id']))
        # Verify the original bytes/digest of every observed artifact, including failed-attempt
        # archives. Never extract failed evidence or substitute it for successful qualification.
        for proof in self.artifact_proofs:
            aid=proof['id'];p=self.work/f'artifact-{aid}.zip'
            self.c.binary(f'repos/{REPO}/actions/artifacts/{aid}/zip',p,proof['sizeBytes'])
            require(p.stat().st_size==proof['sizeBytes'] and hashfile(p)==proof['zipSha256'],'downloaded artifact differs: '+proof['name'])
            proof['selectedForRelease']=self.selected_artifacts.get(proof['name']) is proof;proof.setdefault('currentSuccessfulEvidence',False)

    def artifact(self,name,limit):
        require(name in self.selected_artifacts,'required artifact not bound: '+name)
        a=self.selected_artifacts[name];require(a['sizeBytes']<=limit,'artifact exceeds requested bound')
        return self.work/f'artifact-{a["id"]}.zip',a.copy()
    def prepare(self):
        head,tree,base=self.lineage();gates=self.outcomes(head,base);self.bind_artifacts();p,meta=self.artifact('wallforge-candidate-unpublished',MAX_PACKAGE);tar=self.work/self.tar
        with zipfile.ZipFile(p) as z:
            require(len(z.namelist())==2 and set(z.namelist())=={self.tar,'SHA256SUMS.txt'},'unexpected package ZIP members')
            require(z.getinfo(self.tar).file_size<=MAX_PACKAGE and z.getinfo('SHA256SUMS.txt').file_size<=1024,'oversize package member')
            original=z.read('SHA256SUMS.txt');tar.write_bytes(z.read(self.tar))
        sha=hashfile(tar);require(original.decode().split()==[sha,self.tar],'package checksum mismatch')
        with tarfile.open(tar) as t:
            for n,v in [('SOURCE_COMMIT.txt',self.source),('VERSION.txt',self.i['version'])]:
                m=[m for m in t.getmembers() if m.name in (n,'./'+n)];require(len(m)==1 and m[0].isfile() and m[0].size<=128 and t.extractfile(m[0]).read().decode().strip()==v,'embedded source/version mismatch')
        self.c.attestation(tar,self.source);native=[]
        for distro in DISTROS:
            zpath,nmeta=self.artifact('native-ubuntu-evidence-'+distro,MAX_EVIDENCE)
            with zipfile.ZipFile(zpath) as z:
                names=[n for n in z.namelist() if n.endswith('native-validated-SHA256SUMS.txt')];require(len(names)==1 and z.getinfo(names[0]).file_size<=1024 and z.read(names[0])==original,'native manifest mismatch: '+distro)
                # Storage release gate: exact successful artifact, actual native and installed-browser evidence.
                required={
                    'storage-native-evidence.txt': ('PASS native storage admin:', 'PASS native storage viewer:', 'stalled remote not probed', 'PASS actual kernel namespace pseudo mount present', 'PASS deterministic storage fixture cleanup'),
                    'native-storage-browser-results.txt': ('PASS actual installed storage browser:', 'stalled remote'),
                    'native-install-progress.txt': ('[WallForge] DONE final-verification (','Verified services and exact loopback HTTPS build identity.'),
                }
                for name,markers in required.items():
                    evidence=[n for n in z.namelist() if n.endswith('/'+name) or n==name]
                    require(len(evidence)==1 and z.getinfo(evidence[0]).file_size<=65536,'missing/oversize '+name+': '+distro)
                    data=z.read(evidence[0]).decode();require(all(marker in data for marker in markers),'storage gate marker missing: '+distro+' '+name)
            upath,umeta=self.artifact('native-storage-upgrade-evidence-'+distro,MAX_EVIDENCE)
            with zipfile.ZipFile(upath) as z:
                names=[n for n in z.namelist() if n.endswith('previous-upgrade-SHA256SUMS.txt')]
                require(len(names)==1 and z.getinfo(names[0]).file_size<=1024 and z.read(names[0])==original,'previous upgrade manifest mismatch: '+distro)
                evidence=[n for n in z.namelist() if n.endswith('previous-upgrade-result.txt')]
                require(len(evidence)==1 and z.getinfo(evidence[0]).file_size<=1024 and 'PASS exact released 0.3.15 to candidate 0.4.0 upgrade:' in z.read(evidence[0]).decode(),'previous upgrade evidence missing: '+distro)
                for name,marker in (('previous-apt-timeout-result.txt','PASS actual isolated APT HTTP timeout'),('previous-reinstall-progress.txt','[WallForge] DONE final-verification ('),('early-storage-native-evidence.txt','PASS deterministic storage fixture cleanup')):
                    evidence=[n for n in z.namelist() if n.endswith('/'+name) or n==name]
                    require(len(evidence)==1 and z.getinfo(evidence[0]).file_size<=65536 and marker in z.read(evidence[0]).decode(),'APT timeout/reinstall evidence missing: '+distro+' '+name)
            native.append(nmeta|{'previousReleaseUpgrade':umeta})
        assets={self.tar:tar}
        for lang in ('en','fa'):
            name=f'INSTALL-{self.tag}.{lang}.md';src=self.docs/f'INSTALL_{self.tag}.{lang}.md';require(src.is_file() and 0<src.stat().st_size<=65536 and self.tag in src.read_text(),'missing/wrong version guide');target=self.work/name;target.write_bytes(src.read_bytes());assets[name]=target
        notes=self.docs/f'RELEASE_NOTES_{self.tag}.md';require(notes.is_file() and 0<notes.stat().st_size<=65536 and self.tag in notes.read_text(),'missing/wrong release notes');body=notes.read_text()
        ci={'version':self.i['version'],'mainCommit':self.source,'mainTree':tree,'qualifiedPr':self.i['pr'],'qualifiedPrHead':head,'gates':gates,'package':meta|{'tarSha256':sha,'signedProvenanceVerified':True},'nativeValidators':native,'artifactProducerProofs':self.artifact_proofs,'releaseController':self.controller_proof,'nativeTargets':list(DISTROS),'independentSecurityAudit':'not claimed','productionDeployment':'not claimed'}
        p=self.work/'CI-GATES.json';p.write_text(json.dumps(ci,sort_keys=True,indent=2)+'\n');assets[p.name]=p;p=self.work/'SHA256SUMS.txt';p.write_text(''.join(f'{hashfile(assets[n])}  {n}\n' for n in sorted(assets)));assets[p.name]=p
        return assets,body
    def tag_ref(self):
        r=self.c.get_optional(f'repos/{REPO}/git/ref/tags/{self.tag}')
        if r is None:return None
        o=r['object'];require(o['type']=='commit' and o['sha']==self.source,'tag target mismatch');return o['sha']
    def releases(self):return [r for r in self.c.pages(f'repos/{REPO}/releases?per_page=100') if r['tag_name']==self.tag]
    def draft(self,id,body):
        self.main();matches=self.releases();require(len(matches)==1 and matches[0]['id']==id,'missing/duplicate/wrong release');r=self.c.api(f'repos/{REPO}/releases/{id}');require(r['id']==id and r['draft'] and not r['prerelease'] and r['tag_name']==self.tag and r['target_commitish']==self.source,'wrong draft target/status');require(r['name']==f'WallForge {self.tag}' and r['body']==body,'wrong draft title/notes');self.tag_ref();return r
    def verify_assets(self,r,assets,complete=False):
        names=[a['name'] for a in r['assets']];require(len(set(names))==len(names) and set(names)<=set(assets),'duplicate/unknown asset')
        if complete:require(set(names)==set(assets),'incomplete draft')
        for a in r['assets']:
            p=assets[a['name']];require(a['state']=='uploaded' and a['size']==p.stat().st_size and a.get('digest')=='sha256:'+hashfile(p),'asset not exact/settled');dest=self.work/f'download-{a["id"]}';self.c.binary(f'repos/{REPO}/releases/assets/{a["id"]}',dest,a['size'],asset=True);require(hashfile(dest)==hashfile(p),'downloaded asset mismatch')
        return set(names)
    def release(self,assets,body):
        self.main();mode=self.i['mode'];id=self.i['release_id'];matches=self.releases();tag=self.tag_ref()
        if mode=='verify':
            if matches:
                require(len(matches)==1 and id in (0,matches[0]['id']),'release conflict');self.verify_assets(self.draft(matches[0]['id'],body),assets)
            else:require(id==0 and tag is None,'unexpected existing tag/ID')
            print('PASS verified exact qualified source, signed archive and both native validators; no mutation');return
        if mode=='stage':
            if id==0:
                require(not matches and tag is None,'new draft requires absent release/tag');self.main();created=self.c.api(f'repos/{REPO}/releases',{'tag_name':self.tag,'target_commitish':self.source,'name':f'WallForge {self.tag}','body':body,'draft':True,'prerelease':False},'POST');id=created['id'];require(type(id) is int and id>0,'draft create failed')
            existing=self.verify_assets(self.draft(id,body),assets)
            for name,path in assets.items():
                if name in existing:continue
                require(name not in {a['name'] for a in self.draft(id,body)['assets']},'concurrent asset creation; stop');self.c.upload(id,name,path);require(name in self.verify_assets(self.draft(id,body),assets),'uploaded asset absent')
            self.verify_assets(self.draft(id,body),assets,True);print('PASS exact complete draft left unpublished, numeric release ID',id);return
        self.verify_assets(self.draft(id,body),assets,True);self.main();self.tag_ref();self.c.api(f'repos/{REPO}/releases/{id}',{'draft':False,'prerelease':False,'make_latest':'true'},'PATCH');r=self.c.api(f'repos/{REPO}/releases/{id}');require(not r['draft'] and not r['prerelease'] and r['target_commitish']==self.source and self.tag_ref()==self.source and r['name']==f'WallForge {self.tag}' and r['body']==body,'published metadata mismatch');require(self.c.api(f'repos/{REPO}/releases/latest')['id']==id,'release not latest');self.verify_assets(r,assets,True);print('PASS published exact verified release',r['html_url'])

def main():
    require(os.environ.get('GITHUB_REPOSITORY')==REPO and os.environ.get('GITHUB_REF')=='refs/heads/main' and os.environ.get('GITHUB_EVENT_NAME')=='workflow_dispatch','wrong repository/ref/event')
    i=parse_input(json.loads(os.environ['RELEASE_INPUT']));require(os.environ.get('GITHUB_SHA')==i['controller'],'workflow checkout must be exact current main controller')
    with tempfile.TemporaryDirectory() as td:
        q=Qualification(GitHub(),i,pathlib.Path(td),pathlib.Path('docs'));assets,body=q.prepare();q.release(assets,body)
if __name__=='__main__':main()
