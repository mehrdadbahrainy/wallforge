"""Generate deterministic A1 UI contract fixtures from the exact reviewed
backend's pure catalogue and parser. No host/profile files, NSS, UFW or
network commands are accessed; readbacks are simulated for display tests."""
import hashlib
import json
import pathlib
import subprocess
import types
from unittest import mock

REF='d1a0c8b5bc3c95198185bcbdcb61ff1e0c729f15'
source=subprocess.check_output(['git','show',REF+':ops/agent/wallforge-agent.py'])
a=types.ModuleType('fixture_application_profile_agent')
a.__file__='wallforge-agent.py'
exec(compile(source,'wallforge-agent.py','exec'),a.__dict__)
def profile(name,ports,title='Fixture',description='Synthetic profile'):
    return f'[{name}]\ntitle={title}\ndescription={description}\nports={ports}\n'.encode()

files={
 'safe':profile('WF Safe','18080/tcp|18082:18084/udp',title='Trusted web service',description='Numeric TCP and UDP'),
 'protected':profile('WF Protected','21:23/tcp'),
 'broad':profile('WF Broad','any'),
 'named':profile('WF Named','http/tcp'),
 'implicit':profile('WF Implicit','18090'),
 'duplicate':profile('WF Overlap','18080:18082/tcp|18082/tcp'),
 'bad':profile('WF Invalid','18080:18082'),
 'noncanonical':profile('WF Noncanonical','18082,18080/tcp'),
 'extra':profile('WF Extra','18092/tcp')+b'extra=unsupported\n',
 'default':b'[DEFAULT]\ntitle=Inherited\ndescription=Inherited\nports=18090/tcp\n[WF Inherited]\n',
 'collision':profile('WF Service','18091/tcp'),
 'duplicate-a':profile('WF Duplicate','18093/tcp'),
 'duplicate-z':profile('WF Duplicate','18094/udp'),
 'case-a':profile('WF Case','18095/tcp'),
 'case-z':profile('wf case','18096/tcp'),
 'control':profile('WF Control','18097/tcp',description='bad\u202econtrol'),
 'unicode':profile('WF Unicode','18100/tcp',title='سرویس آزمایشی',description='Plain text <img src=x onerror=alert(1)>'),
 **{f'fixture-{i:02}':profile(f'WF Paginated {i:02}',f'{18200+i}/tcp') for i in range(25)}
}
trusted=(frozenset({'http','www','wf service'}),'a'*64)
def catalog(*,fs=files,directory_issues=(),services=(trusted,None),protected={22,5443},version=a.QUALIFIED_UFW_VERSION,changed=False):
    backend=mock.Mock();backend.rule_version.return_value=version
    if protected is None:backend.protected_ports.side_effect=a.Rejected('unqualified')
    else:backend.protected_ports.return_value=protected
    if changed:
        readbacks=mock.patch.object(a,'profile_directory_snapshot',side_effect=[(fs,list(directory_issues)),({'different':profile('WF Changed','18081/tcp')},[])])
    else:readbacks=mock.patch.object(a,'profile_directory_snapshot',return_value=(fs,list(directory_issues)))
    with readbacks,mock.patch.object(a,'observe_profile_services',return_value=services),mock.patch.object(a.socket,'getservbyname',side_effect=AssertionError('NSS forbidden')):
        return a.profile_catalogue(backend)

out=dict(backend=REF,sourceSha256=hashlib.sha256(source).hexdigest(),
         qualified=catalog(),dockerQualified=catalog(fs={**files,'docker-protected':profile('WF Docker Management','5444/tcp')},protected={22,5443,5444}),empty=catalog(fs={}),
         dbNss=catalog(services=(None,'service-nss-unqualified')),
         untrusted=catalog(directory_issues=['untrusted-or-unreadable-file']),
         serviceUnavailable=catalog(services=(None,'service-source-unavailable')),
         protectionUnavailable=catalog(protected=None),
         changed=catalog(changed=True),versionMismatch=catalog(version='0.36.2-7'))
pathlib.Path('frontend/application-profile-fixture.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
