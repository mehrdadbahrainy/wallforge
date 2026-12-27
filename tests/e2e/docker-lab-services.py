"""Disposable Docker lab only: compare actual unprivileged systemd data to authenticated API."""
import http.cookiejar, json, os, pathlib, secrets, ssl, subprocess, sys, time, urllib.error, urllib.request
from apt_catalogue_checks import verify_catalogue

assert pathlib.Path('/.dockerenv').exists() and os.geteuid() == 0
assert os.environ.get('WALLFORGE_DISPOSABLE_LAB') == '1'
expected = sys.argv[1]
assert expected in ('systemd', 'unavailable')
tls = ssl.create_default_context(cafile='/opt/wallforge/tls/localhost.crt')
base = 'https://127.0.0.1:5443'
def client():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(c, route, body=None, token=None):
    headers = {'Content-Type':'application/json'} if body is not None else {}
    if token: headers['X-WallForge-CSRF'] = token
    req = urllib.request.Request(base + route, data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with c.open(req,timeout=20) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read()) if e.headers.get('Content-Type','').startswith('application/json') else {}
for _ in range(60):
    try:
        if call(client(),'/api/health')[0]==200: break
    except (urllib.error.URLError, TimeoutError): pass
    time.sleep(.5)
else: raise RuntimeError('HTTPS API unavailable')
admin,viewer=client(),client()
def login(c,name,group,role):
    # Fresh fixture accounts only. No credentials printed or mounted.
    password=secrets.token_hex(24)
    subprocess.run(['useradd','-M','-G',group,'-s','/bin/bash',name],check=True)
    subprocess.run(['chpasswd'],input=f'{name}:{password}\n',text=True,check=True)
    _,csrf=call(c,'/api/auth/csrf')
    code,session=call(c,'/api/auth/login',dict(userName=name,password=password),csrf['token'])
    assert code==200 and session['role']==role and session['mode']=='docker-lab'
    _,csrf=call(c,'/api/auth/csrf')
    return csrf['token']
token=login(admin,'wf-lab-svc-admin','wallforge-admin','admin')
viewerToken=login(viewer,'wf-lab-svc-viewer','wallforge-viewer','viewer')
prefix='/api/host/services/'
assert call(client(),prefix+'inventory')[0]==401
assert call(viewer,prefix+'inventory')[0]==403
code,data=call(admin,prefix+'inventory')
if expected=='systemd':
    assert pathlib.Path('/proc/1/comm').read_text().strip()=='systemd'
    assert pathlib.Path('/run/dbus/system_bus_socket').is_socket(), 'Expected local D-Bus socket for unprivileged systemd inspection'
    assert code==200 and data['mode']=='docker-lab' and data['readOnly'] is True
    args=['runuser','-u','wallforge-api','--','/usr/bin/systemctl','list-units','--all','--type=service','--no-legend','--no-pager','--plain']
    local=subprocess.check_output(args,text=True,env={**os.environ,'LC_ALL':'C'})
    actual={x['unit']:x for x in data['units']}
    expected_units={f[0]:f for line in local.splitlines() if len(f:=line.split())>=4 and f[0].endswith('.service')}
    assert expected_units and all(name in actual for name in expected_units)
    assert all(actual[name]['load']==f[1] and actual[name]['active']==f[2] and actual[name]['sub']==f[3] for name,f in expected_units.items())
    assert all(not x['actions'] for x in actual.values())
    pkgs={p['package']:p for p in data['catalog']}
    assert pkgs['ufw']['installed']==subprocess.check_output(['dpkg-query','-W','-f=${Version}','ufw'],text=True)
    assert all(not x['job'] for x in pkgs.values())
    for name,p in pkgs.items():
        policy=subprocess.check_output(['runuser','-u','wallforge-api','--','/usr/bin/apt-cache','policy',name],text=True,env={**os.environ,'LC_ALL':'C'})
        candidate=next((line.strip()[11:] for line in policy.splitlines() if line.strip().startswith('Candidate: ')), 'unknown (local APT cache)')
        assert p['candidate']==candidate,(name,p['candidate'],candidate)
    assert pkgs['nginx']['candidate'] not in ('(none)','unknown (local APT cache)'), 'Installer-updated Ubuntu package lists should be retained'
    print('PASS actual Docker systemd inventory and package metadata compared to local commands')
else:
    assert code==503 and 'Docker lab service inventory unavailable' in data['error'],(code,data)
    print('PASS Docker without systemd reports unavailable rather than an empty/fabricated list')
assert not pathlib.Path('/run/wallforge-agent/control.sock').exists()
assert call(admin,prefix+'logs?unit=ufw.service')[0]==503
assert call(viewer,prefix+'logs?unit=ufw.service')[0]==403
assert call(admin,prefix+'action',dict(unit='nginx.service',action='start',acknowledged=True),token)[0]==503
assert call(viewer,prefix+'action',dict(unit='nginx.service',action='start',acknowledged=True),viewerToken)[0]==403
assert call(admin,prefix+'action',dict(unit='nginx.service',action='start',acknowledged=True))[0]==400
for op in ['preview','apply','confirm','rollback']:
    assert call(admin,'/api/host/firewall/changes/'+op,{'changeId':'a'*48},token)[0]==503
assert call(admin,'/api/host/firewall/changes/pending')[0]==503
assert call(admin,'/api/host/firewall/changes/history')[0]==503
print('PASS Docker admin/viewer/CSRF boundaries, no native mutation agent, all mutations and logs fail closed')

# Catalogue is independent of systemd. The standard no-systemd Docker path can verify
# actual repository and installed metadata even if the strict Linux systemd fixture cannot start.
verify_catalogue(lambda path:call(admin,path),lambda path:call(viewer,path),lambda path:call(client(),path),False)
