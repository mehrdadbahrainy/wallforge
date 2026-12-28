"""Generate exact UI contracts from reviewed P2C backend and its own simulated
read-only fixture. No real host, network, UFW commands or topology changes."""
import hashlib
import json
import pathlib
import subprocess
import types
from unittest import mock

REF='aa8377623440c2c2c7d7ddc22e07e42a1fa112df'
source=subprocess.check_output(['git','show',REF+':ops/agent/wallforge-agent.py'])
a=types.ModuleType('fixture_annotation_agent')
a.__file__='wallforge-agent.py'
exec(compile(source,'wallforge-agent.py','exec'),a.__dict__)
tests=subprocess.check_output(['git','show',REF+':tests/agent/test_safe_apply.py']).decode()
tests=tests.replace("spec=importlib.util.spec_from_file_location('agent',pathlib.Path(__file__).parents[2]/'ops/agent/wallforge-agent.py')\na=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)","")
ns={'a':a,'__name__':'fixture_annotation_tests','__file__':'test_safe_apply.py'}
exec(compile(tests,'test_safe_apply.py','exec'),ns)
case=ns['SafeApplyTests']()
case.setUp()
try:
    rule=ns['rule']
    base=rule(18080); r=dict(base,logMode='log',comment='Rule 42 - سلام')
    replacement=dict(base,logMode='log-all',comment='All matching')
    outbound=dict(rule(18081,6),protocol='udp',direction='out',interface='eth0',portStart=None,portEnd=None,sourcePorts=[[23000,23000]],destinationPorts=[[18081,18081]],logMode='none',comment='IPv6 UDP')
    case.backend.list += [r,outbound]
    cap=case.agent.rule_inventory()
    case.backend.live_valid=False
    unavailable=case.agent.rule_inventory()
    case.backend.live_valid=True
    with mock.patch.object(a.secrets,'token_hex',lambda length:'a'*(length*2)):
        preview=case.preview(replacement,'update',2)
        pending=case.change('apply',preview['changeId'])
        # Use a fresh simulated preimage; the backend test double's legacy
        # route_live_snapshot signature does not model annotation recovery.
        second=ns['SafeApplyTests']();second.setUp()
        try:
            second.backend.list += [r,outbound]
            clearing=second.preview(dict(base,logMode='none',comment=None),'update',2)
        finally:second.tearDown()
    result=dict(backend=REF,sourceSha256=hashlib.sha256(source).hexdigest(),
                snapshot=cap,unavailable=unavailable,base=base,annotated=r,replacement=replacement,outbound=outbound,
                preview=preview,pending=pending,clearing=clearing)
    pathlib.Path('frontend/annotation-capability-fixture.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
finally:
    case.tearDown()
