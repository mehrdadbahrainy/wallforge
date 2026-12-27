"""Shared real catalogue checks; caller must prove disposable isolated target."""
import hashlib,json,os,pathlib,subprocess,time,urllib.parse

def package_state():
    lists=pathlib.Path('/var/lib/apt/lists')
    # Observe metadata timestamp/size, not atime; no writes or repo refresh by listing.
    return (hashlib.sha256(pathlib.Path('/var/lib/dpkg/status').read_bytes()).hexdigest(),
            sorted((p.name,p.stat().st_size,p.stat().st_mtime_ns) for p in lists.iterdir() if p.is_file()))
def user_read(*argv):
    return subprocess.check_output(['runuser','-u','wallforge-api','--',*argv],text=True,env={**os.environ,'LC_ALL':'C'})
def verify_catalogue(admin_get,viewer_get,anon_get,native):
    route='/api/host/services/packages'
    before=package_state()
    assert anon_get(route)[0]==401
    assert viewer_get(route)[0]==403
    assert admin_get(route+'?q=%3B%20id')[0]==400
    assert admin_get(route+'?limit=26')[0]==400
    start=time.monotonic()
    code,payload=admin_get(route+'?q=ufw&limit=5')
    assert code==200,(code,payload)
    assert payload['readOnly'] is True and payload['indexCount']>0 and payload['oldestIndexUtc'] and payload['newestIndexUtc']
    assert payload['observedAtUtc'] and len(payload['cacheVersion'])==64
    package=next(item for item in payload['items'] if item['name']=='ufw')
    policy=user_read('/usr/bin/apt-cache','policy','ufw')
    expected={line.strip().split(': ',1)[0]:line.strip().split(': ',1)[1] for line in policy.splitlines() if line.strip().startswith(('Installed: ','Candidate: '))}
    assert package['installedVersion']==expected['Installed'] and package['installedState']=='installed',(package,expected)
    assert package['candidateVersion']==expected['Candidate'] and package['candidateState']=='available'
    assert package['installationSupported']==native
    files=user_read('/usr/bin/dpkg-query','-L','ufw').splitlines()
    expected_units={p.rsplit('/',1)[-1] for p in files if p.rsplit('/',1)[0] in ('/usr/lib/systemd/system','/lib/systemd/system','/etc/systemd/system') and p.endswith('.service')}
    assert expected_units and set(package['units'])==expected_units and package['serviceEvidence']=='installed-package-file-list'
    # The lexicographically earlier libnginx-* repository entries may fill the first page.
    # Request a valid cursor immediately before nginx against the same snapshot.
    params=urllib.parse.urlencode(dict(q='nginx',after='nginw',cacheVersion=payload['cacheVersion'],limit=5))
    code,payload=admin_get(route+'?'+params)
    assert code==200 and all('nginx' in item['name'] for item in payload['items']),(code,payload)
    nginx=next(item for item in payload['items'] if item['name']=='nginx')
    expected_policy=user_read('/usr/bin/apt-cache','policy','nginx')
    values={line.strip().split(': ',1)[0]:line.strip().split(': ',1)[1] for line in expected_policy.splitlines() if line.strip().startswith(('Installed: ','Candidate: '))}
    assert nginx['candidateVersion']==values['Candidate'],(nginx,values)
    assert nginx['installationSupported']==native
    if values['Installed']=='(none)':
        assert nginx['installedState']=='not-installed' and nginx['installedVersion'] is None and nginx['serviceEvidence']=='unknown' and not nginx['units']
    else: assert nginx['installedVersion']==values['Installed']
    code,first=admin_get(route+'?limit=3')
    assert code==200,(code,first)
    names=[p['name'] for p in first['items']]
    assert len(names)==3 and names==sorted(names) and first['nextCursor']==names[-1]
    params=urllib.parse.urlencode(dict(limit=3,after=first['nextCursor'],cacheVersion=first['cacheVersion']))
    code,second=admin_get(route+'?'+params)
    assert code==200,(code,second)
    second_names=[p['name'] for p in second['items']]
    assert second_names and second_names==sorted(second_names) and min(second_names)>max(names)
    assert second['cacheVersion']==first['cacheVersion']
    assert all(not x['installationSupported'] for x in first['items']+second['items'] if not native or x['name'] not in ('ufw','nginx','openssh-server'))
    bad=urllib.parse.urlencode(dict(after=names[-1],cacheVersion='a'*64,limit=3))
    assert admin_get(route+'?'+bad)[0]==409
    code,empty=admin_get(route+'?q=wf-no-such-package-9a7f0b2a1')
    assert code==200 and empty['items']==[]
    assert package_state()==before,'Listing altered local APT metadata or dpkg state'
    print(json.dumps(dict(catalogueChecks='actual local APT and dpkg comparison, pagination, role boundary, no writes, no arbitrary install',elapsedMs=round((time.monotonic()-start)*1000),native=native,indexCount=first['indexCount'],pageNames=names,nextNames=second_names)))
