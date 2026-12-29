"""One release only. Verify-only is the initial mode. No create/delete/clobber."""
import hashlib, json, os, pathlib, re, shutil, subprocess, tarfile, tempfile, zipfile
import urllib.request, urllib.parse
REPO='mehrdadbahrainy/wallforge'; TAG='v0.3.14'
SOURCE='19e6a80caa4ef56a1f2f1df7f77e14ec412585e6'; TREE='dfcc21f198aa6398ef9733844736638ccad62dd6'
RUN=52435131261; PACKAGE=18107044432; NATIVE=18111407971; NATIVE_JOB=162204666296
TAR='wallforge-v0.3.14-linux-x64.tar.gz'; TAR_SHA='cb24b8e3fc802c3b069559e00523fcc7326d63791f314a98efcec7e400c47d07'
PKG_SHA='96a5e3df9584b845eb2c867fdc3cdc73704740f07482b61a77332730f66143c7'; EVID_SHA='7a7ac8facbd57cbdc868fffac9c49b3279d11cad1bf55d77ef10265b1d2e4f9e'
FILES={TAR:TAR_SHA,'INSTALL-v0.3.14.en.md':'53a577945759f10f5dae27c28847ace076755555530697f34da8a9148f7872b9','INSTALL-v0.3.14.fa.md':'a2dd08e579fab7e7fb3648ec18b7b52fec65f42a383ed1a20a3ecd51b9dc2b76','CI-GATES.json':'bca3e3206e68f397d2c5b8d272b4af54c55f7784ee357ac1ec020776494b1711'}
HERE=pathlib.Path(__file__).resolve().parent

def require(c,msg):
    if not c: raise RuntimeError(msg)
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def gh(*args,**kw):return subprocess.run(['gh',*args],check=True,**kw)
def api(path):return json.loads(gh('api',path,stdout=subprocess.PIPE).stdout)
def binary(path,out):
    # Actions artifact archive endpoint accepts JSON then redirects to bytes;
    # release asset endpoint specifically needs octet-stream.
    args=['api',path]
    if '/actions/artifacts/' not in path:args+=['-H','Accept: application/octet-stream']
    with out.open('wb') as f:gh(*args,stdout=f)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None

def upload_to_id(id,name,p):
    require(type(id) is int and id>0 and p.name==name,'invalid pinned upload')
    url=f'https://uploads.github.com/repos/{REPO}/releases/{id}/assets?'+urllib.parse.urlencode({'name':name})
    req=urllib.request.Request(url,data=p.read_bytes(),method='POST',headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json','Content-Type':'application/octet-stream','X-GitHub-Api-Version':'2022-11-28'})
    # Never redirect an authenticated upload, retry, or delete a colliding asset.
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=180) as f:
        require(f.status==201,'asset upload did not return Created')
        result=json.loads(f.read(65537));require(result['name']==name and result['state']=='uploaded','unexpected created asset')
def check_main():
    require(api(f'repos/{REPO}/git/ref/heads/main')['object']['sha']==SOURCE,'main moved')
    require(api(f'repos/{REPO}/git/commits/{SOURCE}')['tree']['sha']==TREE,'main tree mismatch')
def artifact(id,expected,name):
    a=api(f'repos/{REPO}/actions/artifacts/{id}')
    require(a['id']==id and not a['expired'] and a['name']==name and a['digest']=='sha256:'+expected and a['workflow_run']['id']==RUN and a['workflow_run']['head_sha']==SOURCE,'artifact identity mismatch')
def check_run():
    r=api(f'repos/{REPO}/actions/runs/{RUN}')
    require(r['head_sha']==SOURCE and r['head_branch']=='main' and r['event']=='push' and r['status']=='completed','main run mismatch')
    j=api(f'repos/{REPO}/actions/runs/{RUN}/jobs?per_page=100')['jobs']; by={x['name']:x for x in j}
    require(set(by)=={'package','native-ubuntu','native-package-transactions','validate','writable-docker'},'unexpected main jobs')
    require(by['native-ubuntu']['id']==NATIVE_JOB and all(by[x]['conclusion']=='success' for x in ('package','native-ubuntu','native-package-transactions')),'native qualification absent')
    require(all(by[x]['conclusion']=='failure' for x in ('validate','writable-docker')),'recorded cgroup limitations changed')
def tag_ref():
    r=subprocess.run(['gh','api',f'repos/{REPO}/git/ref/tags/{TAG}'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if r.returncode:
        require(b'HTTP 404' in r.stderr,'tag lookup failed'); return None
    o=json.loads(r.stdout)['object']; require(o['type']=='commit' and o['sha']==SOURCE,'tag target mismatch'); return o['sha']
def current_draft(id):
    check_main(); r=api(f'repos/{REPO}/releases/{id}')
    require(r['id']==id and r['draft'] and not r['prerelease'] and r['tag_name']==TAG,'release no longer exact draft')
    require(r['target_commitish']==SOURCE or (r['target_commitish']=='main' and tag_ref()==SOURCE),'draft target mismatch')
    tag_ref()
    pages=json.loads(gh('api','--paginate','--slurp',f'repos/{REPO}/releases?per_page=100',stdout=subprocess.PIPE).stdout)
    matches=[x for page in pages for x in page if x['tag_name']==TAG]
    require(len(matches)==1 and matches[0]['id']==id,'duplicate or missing release')
    return r

def verify_assets(r,assets,work,complete=False):
    names=[x['name'] for x in r['assets']]; require(len(set(names))==len(names) and set(names)<=set(assets),'unknown/duplicate release assets')
    if complete: require(set(names)==set(assets),'missing release assets')
    for x in r['assets']:
        name=x['name']; p=work/('asset-'+str(x['id'])); expected=assets[name]
        require(x['state']=='uploaded' and x['size']==expected.stat().st_size and x.get('digest')=='sha256:'+digest(expected),'existing asset not exact or upload unsettled: '+name)
        binary(f'repos/{REPO}/releases/assets/{x["id"]}',p); require(digest(p)==digest(expected),'downloaded draft asset mismatch: '+name)
    return set(names)

def main():
    require(os.environ.get('GH_REPO')==REPO and os.environ.get('GITHUB_REF')=='refs/heads/publication/v0.3.14','wrong repository/ref')
    mode=json.loads((HERE/'mode.json').read_text()); require(set(mode)=={'mode','release_id'} and mode['mode'] in ('verify','stage','publish'),'bad mode')
    check_main(); check_run(); artifact(PACKAGE,PKG_SHA,'wallforge-candidate-unpublished'); artifact(NATIVE,EVID_SHA,'native-ubuntu-evidence')
    with tempfile.TemporaryDirectory() as td:
        w=pathlib.Path(td); p=w/'package.zip'; e=w/'native.zip'; binary(f'repos/{REPO}/actions/artifacts/{PACKAGE}/zip',p); binary(f'repos/{REPO}/actions/artifacts/{NATIVE}/zip',e)
        require(digest(p)==PKG_SHA and digest(e)==EVID_SHA,'archive hash mismatch')
        with zipfile.ZipFile(p) as z:
            require(set(z.namelist())=={TAR,'SHA256SUMS.txt'},'unexpected package members'); original=z.read('SHA256SUMS.txt'); require(original.decode().split()==[TAR_SHA,TAR],'package manifest mismatch'); (w/TAR).write_bytes(z.read(TAR))
        with zipfile.ZipFile(e) as z:
            names=[n for n in z.namelist() if n.endswith('native-validated-SHA256SUMS.txt')];require(len(names)==1 and z.read(names[0])==original,'native validated manifest mismatch')
        require(digest(w/TAR)==TAR_SHA,'candidate tar digest mismatch')
        with tarfile.open(w/TAR) as t:
            for n,v in [('SOURCE_COMMIT.txt',SOURCE),('VERSION.txt','0.3.14')]:require(t.extractfile('./'+n).read().decode().strip()==v,'embedded identity mismatch')
        assets={TAR:w/TAR}
        for n in FILES:
            if n!=TAR:assets[n]=HERE/n
            require(digest(assets[n])==FILES[n],'staged byte mismatch: '+n)
        sums=HERE/'SHA256SUMS.txt'; require(sums.read_text()==''.join(f'{FILES[n]}  {n}\n' for n in FILES),'release manifest bytes mismatch');assets[sums.name]=sums
        print('PASS exact main package/native manifest and all five staged release assets')
        if mode['mode']=='verify':
            require(mode['release_id'] is None,'verify mode must not authorize mutation')
            pages=json.loads(gh('api','--paginate','--slurp',f'repos/{REPO}/releases?per_page=100',stdout=subprocess.PIPE).stdout)
            matches=[r for page in pages for r in page if r['tag_name']==TAG]
            require(len(matches)==1,'expected one existing release draft')
            id=matches[0]['id']; r=current_draft(id); existing=verify_assets(r,assets,w)
            print('Verified existing draft ID',id,'assets',sorted(existing),'missing',sorted(set(assets)-existing));return
        id=mode['release_id']; require(type(id) is int and id>0,'explicit numeric draft ID required')
        r=current_draft(id); existing=verify_assets(r,assets,w)
        if mode['mode']=='stage':
            for n in assets:
                if n in existing:continue
                r=current_draft(id);require(n not in {x['name'] for x in r['assets']},'asset appeared concurrently; stop')
                upload_to_id(id,n,assets[n])
                require(n in verify_assets(current_draft(id),assets,w),'upload missing after readback')
            verify_assets(current_draft(id),assets,w,True);print('PASS exact complete draft; left unpublished');return
        # Distinct owner-authorized mode: no upload or creation here.
        verify_assets(current_draft(id),assets,w,True);check_main();tag_ref()
        gh('api','--method','PATCH',f'repos/{REPO}/releases/{id}','-F','draft=false','-F','prerelease=false','-f','make_latest=true',stdout=subprocess.DEVNULL)
        r=api(f'repos/{REPO}/releases/{id}');require(not r['draft'] and not r['prerelease'] and r['tag_name']==TAG and tag_ref()==SOURCE,'published metadata mismatch');verify_assets(r,assets,w,True);print('PASS published exact verified release')

if __name__=='__main__':main()
