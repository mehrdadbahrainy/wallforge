"""Generate typed status fixture from exact reviewed D1 source (mocked fixed reads only)."""
import argparse,json,pathlib,subprocess,sys
from unittest import mock
p=argparse.ArgumentParser()
p.add_argument('backend',type=pathlib.Path)
args=p.parse_args()
assert subprocess.check_output(['git','-C',str(args.backend),'rev-parse','HEAD^{tree}'],text=True).strip()=='c9769ba7a66a2ac1fd8f5bc8d4afd01f11731871'
sys.path.insert(0,str(args.backend/'tests/agent'))
from test_ufw_status_details import a,DEFAULT,CONF
def case(version=None,config=(DEFAULT,CONF),status='Status: active\n',after=None,observe=True):
    version=version or a.QUALIFIED_UFW_VERSION
    versions=[version] if isinstance(version,Exception) or version!=a.QUALIFIED_UFW_VERSION else [version,version]
    def capture(argv):
        if argv==a.D1_VERSION_ARGV:
            v=versions.pop(0)
            if isinstance(v,Exception):raise v
            return v
        assert argv==a.D1_STATUS_ARGV
        if isinstance(status,Exception):raise status
        return status
    with mock.patch.object(a,'d1_capture',side_effect=capture),mock.patch.object(a,'d1_read_config',side_effect=[config,after or config]):
        return a.d1_status_details(observe=observe)
changed=(DEFAULT.replace(b'IPV6=yes',b'IPV6=no').replace(b'"DROP"',b'"REJECT"'),b'ENABLED=no\nLOGLEVEL=full\n')
out=dict(active=case(status='Status: active\n\n[ 1] secret diagnostic\n'),inactive=case(config=changed,status='Status: inactive\n'),mismatch=case(config=changed),pending=case(observe=False),unknown=case(status=OSError('secret diagnostic')),unqualified=case(version='other'),versionUnavailable=case(version=OSError('secret diagnostic')),configurationUnavailable=case(config=(DEFAULT+b'CUSTOM=bad\n',CONF)),changed=case(after=changed))
print(json.dumps(out,indent=2,sort_keys=True))
