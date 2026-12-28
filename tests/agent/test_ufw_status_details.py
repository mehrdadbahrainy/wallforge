"""D1 status summary. Synthetic files/processes; no actual UFW commands."""
import os
import pathlib
import sys
import subprocess
import tempfile
import time
import unittest
from unittest import mock
from test_safe_apply import a, Backend

DEFAULT=b'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\nDEFAULT_APPLICATION_POLICY="SKIP"\nMANAGE_BUILTINS=no\nIPT_SYSCTL=/etc/ufw/sysctl.conf\nIPT_MODULES=""\n'
CONF=b"ENABLED=yes\nLOGLEVEL=low\n"

class StatusDetailsTests(unittest.TestCase):
    def run_details(self,status="Status: active\n\n[ 1] fake sensitive rule\n",before=(DEFAULT,CONF),after=None,versions=None):
        if after is None:after=before
        versions=versions or [a.QUALIFIED_UFW_VERSION,a.QUALIFIED_UFW_VERSION]
        results=[versions[0],status,versions[1]]
        with mock.patch.object(a,'d1_capture',side_effect=results) as capture,mock.patch.object(a,'d1_read_config',side_effect=[before,after]) as read:
            result=a.d1_status_details()
        return result,capture.call_args_list,read.call_count

    def test_typed_known_and_mismatch(self):
        result,calls,reads=self.run_details()
        self.assertEqual(calls,[mock.call(a.D1_VERSION_ARGV),mock.call(a.D1_STATUS_ARGV),mock.call(a.D1_VERSION_ARGV)])
        self.assertEqual(reads,2);self.assertEqual(result['configuration'],dict(enabled=True,ipv6=True,logging='low',incoming='deny',outgoing='allow',routed='deny',application='skip',manageBuiltins=False))
        self.assertTrue(result['readOnly']);self.assertFalse(result['manageable']);self.assertEqual(result['configurationStatus'],'known')
        self.assertEqual(result['observedManagedStatus'],'active');self.assertEqual(result['agreement'],'matches');self.assertEqual(result['effectivePolicy'],'not-inspected')
        self.assertNotIn('fake sensitive rule',str(result));self.assertLess(len(str(result)),1024)
        changed=(DEFAULT.replace(b'IPV6=yes',b'IPV6=no').replace(b'"DROP"',b'"REJECT"'),b'ENABLED=no\nLOGLEVEL=full\n')
        r=self.run_details(before=changed)[0]
        self.assertEqual(r['agreement'],'mismatch');self.assertFalse(r['configuration']['ipv6']);self.assertEqual(r['configuration']['logging'],'full');self.assertEqual(r['configuration']['routed'],'reject')
        r=self.run_details(status='Status: inactive\n',before=changed)[0]
        self.assertEqual(r['agreement'],'matches')

    def test_fail_closed_inputs_and_drift(self):
        for bad in [DEFAULT+b'IPV6=no\n',DEFAULT.replace(b'IPV6=yes',b'IPV6 =yes'),DEFAULT.replace(b'IPV6=yes',b"IPV6='yes'"),DEFAULT.replace(b'IPV6=yes',b'IPV6=$(bad)'),DEFAULT.replace(b'IPV6=yes',b'IPV6=yes #comment'),DEFAULT+b'UNKNOWN=yes\n',DEFAULT.replace(b'IPT_MODULES=""',b'IPT_MODULES="custom"'),DEFAULT.replace(b'IPV6=yes',b''),DEFAULT+b'\xff',DEFAULT+b'\x00',DEFAULT+b'#'+b'x'*a.D1_CONFIG_LIMIT]:
            with self.subTest(bad=bad[:80]):
                result,calls,reads=self.run_details(before=(bad,CONF))
                self.assertIsNone(result['configuration']);self.assertEqual(result['issues'],['configuration-unavailable']);self.assertEqual(calls,[mock.call(a.D1_VERSION_ARGV)]);self.assertEqual(reads,1)
        for status in ['no status','Status: active\nStatus: inactive\n','Status: inactive\nextra','prefix\nStatus: active\n',a.Rejected('secret'),OSError('raw stderr')]:
            result=self.run_details(status=status)[0]
            self.assertEqual(result['observedManagedStatus'],'unknown');self.assertEqual(result['agreement'],'unknown');self.assertEqual(result['issues'],['managed-status-unavailable']);self.assertIsNotNone(result['configuration'])
        for kwargs in [dict(after=(DEFAULT,CONF.replace(b'low',b'high'))),dict(versions=[a.QUALIFIED_UFW_VERSION,'other']),dict(versions=[a.QUALIFIED_UFW_VERSION,OSError('secret')])]:
            result=self.run_details(**kwargs)[0];self.assertEqual(result['issues'],['configuration-or-version-changed']);self.assertIsNone(result['configuration']);self.assertIsNone(result['observedUfwVersion']);self.assertEqual(result['observedManagedStatus'],'unknown')
        for version in ['other',OSError('secret')]:
            result,calls,reads=self.run_details(versions=[version,'irrelevant']);self.assertIsNone(result['configuration']);self.assertEqual(reads,0);self.assertEqual(len(calls),1);self.assertNotIn('secret',str(result))

    def test_bounded_capture_actual_disposable_child(self):
        def run(code,limit=32,seconds=1):return a._d1_capture_process((sys.executable,'-c',code),limit,seconds)
        self.assertEqual(run('print("safe")'),'safe\n')
        self.assertEqual(run('import sys;sys.stdout.write("x"*32)'),'x'*32)
        for code in ['print("x"*2000000)','import sys;sys.stderr.write("x"*2000000)','import sys;sys.stderr.write("secret")','raise SystemExit(2)','import sys;sys.stdout.buffer.write(b"\\xff")']:
            with self.subTest(code=code),self.assertRaises((a.Rejected,UnicodeError)):run(code)
        start=time.monotonic()
        with self.assertRaises((a.Rejected,a.subprocess.TimeoutExpired)):run('import time;time.sleep(30)',seconds=.15)
        self.assertLess(time.monotonic()-start,2)
        with mock.patch.object(a,'_d1_capture_process',side_effect=AssertionError('arbitrary command')):
            with self.assertRaises(a.Rejected):a.d1_capture(('/usr/sbin/ufw','show','raw'))

    def test_rejected_exited_leader_kills_silent_child_not_unrelated_group(self):
        with tempfile.TemporaryDirectory() as d:
            unrelated=subprocess.Popen((sys.executable,'-c','import time;time.sleep(30)'),start_new_session=True)
            try:
                for n,ending in enumerate(('sys.exit(2)', 'sys.stderr.write("secret")', 'sys.stdout.buffer.write(bytes([255]))')):
                    with self.subTest(ending=ending):
                        pidfile=pathlib.Path(d)/str(n)
                        # Spawn in the helper's private group but close inherited
                        # pipes; rejection must kill child even after leader exited.
                        code=f"import pathlib,subprocess,sys,os;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);pathlib.Path({str(pidfile)!r}).write_text(str(p.pid)+' '+str(os.getpgrp()));{ending}"
                        with self.assertRaises((a.Rejected,UnicodeError)):a._d1_capture_process((sys.executable,'-c',code),32,2)
                        pid,group=map(int,pidfile.read_text().split());self.assertNotEqual(group,unrelated.pid)
                        def alive():
                            try:fields=pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
                            except FileNotFoundError:return False
                            return int(fields[2])==group and fields[0]!='Z'
                        end=time.monotonic()+2
                        while alive() and time.monotonic()<end:time.sleep(.01)
                        self.assertFalse(alive());self.assertIsNone(unrelated.poll())
            finally:unrelated.terminate();unrelated.wait(timeout=2)

    def test_pending_defers_status_command(self):
        with mock.patch.object(a,'d1_capture',side_effect=[a.QUALIFIED_UFW_VERSION,a.QUALIFIED_UFW_VERSION]) as capture,mock.patch.object(a,'d1_read_config',return_value=(DEFAULT,CONF)):
            result=a.d1_status_details(observe=False)
        self.assertEqual(capture.call_args_list,[mock.call(a.D1_VERSION_ARGV),mock.call(a.D1_VERSION_ARGV)])
        self.assertEqual(result['issues'],['pending-change-observation-deferred']);self.assertEqual(result['configurationStatus'],'known');self.assertEqual(result['agreement'],'unknown');self.assertEqual(result['observedManagedStatus'],'unknown')

    def test_read_only_dispatch_strict_and_rate_limited(self):
        with tempfile.TemporaryDirectory() as d:
            now=[0.0];manager=a.SafeApply(Backend(),pathlib.Path(d),clock=lambda:now[0])
            with mock.patch.object(manager,'lock',side_effect=AssertionError('no lock')),mock.patch.object(manager,'recover',side_effect=AssertionError('no recovery')),mock.patch.object(a,'d1_status_details',return_value={'readOnly':True}) as read,mock.patch.object(a,'authorize_actor') as auth:
                request=dict(op='firewall-status-details',actor='alice')
                with self.assertRaises(a.Rejected):manager.dispatch('alice',dict(request,report='raw'))
                self.assertEqual(manager.dispatch('alice',request),{'readOnly':True});auth.assert_called_once_with('alice');read.assert_called_once_with(observe=True)
                with self.assertRaises(a.Rejected):manager.dispatch('alice',request)
                now[0]=4;auth.side_effect=a.Rejected('revoked');manager.journal.write_bytes(b'pending fixture')
                with self.assertRaises(a.Rejected):manager.dispatch('alice',request)
                self.assertEqual(read.call_count,2);self.assertEqual(read.call_args, mock.call(observe=False));self.assertEqual(manager.journal.read_bytes(),b'pending fixture');manager.journal.unlink();self.assertEqual(list(pathlib.Path(d).iterdir()),[])

    def test_descriptor_config_reads_only_fixed_names(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);(root/'ufw').write_bytes(DEFAULT);(root/'ufw.conf').write_bytes(CONF)
            seen=[]
            def open_dir(parts):seen.append(parts);return os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            with mock.patch.object(a,'trusted_profile_directory',side_effect=open_dir),mock.patch.object(a,'read_trusted_profile_file',side_effect=lambda fd,name,limit:(root/name).read_bytes()) as read:
                self.assertEqual(a.d1_read_config(),(DEFAULT,CONF));self.assertEqual(seen,[('etc','default'),('etc','ufw')]);self.assertEqual([x.args[1:] for x in read.call_args_list],[('ufw',a.D1_CONFIG_LIMIT),('ufw.conf',a.D1_CONFIG_LIMIT)])
                for x in read.call_args_list:
                    with self.assertRaises(OSError):os.fstat(x.args[0])

if __name__=='__main__':unittest.main()
