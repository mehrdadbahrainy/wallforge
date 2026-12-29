"""D1 status summary. Synthetic files/processes; no actual UFW commands."""
import errno
import json
import os
import select
import signal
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
        jammy,_,_=self.run_details(versions=[a.JAMMY_UFW_VERSION,a.JAMMY_UFW_VERSION]);self.assertEqual(jammy['configuration'],result['configuration']);self.assertEqual(jammy['observedUfwVersion'],a.JAMMY_UFW_VERSION)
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
        for kwargs in [dict(after=(DEFAULT,CONF.replace(b'low',b'high'))),dict(versions=[a.QUALIFIED_UFW_VERSION,a.JAMMY_UFW_VERSION]),dict(versions=[a.JAMMY_UFW_VERSION,a.QUALIFIED_UFW_VERSION]),dict(versions=[a.QUALIFIED_UFW_VERSION,'other']),dict(versions=[a.QUALIFIED_UFW_VERSION,OSError('secret')])]:
            result=self.run_details(**kwargs)[0];self.assertEqual(result['issues'],['configuration-or-version-changed']);self.assertIsNone(result['configuration']);self.assertIsNone(result['observedUfwVersion']);self.assertEqual(result['observedManagedStatus'],'unknown')
        for version in ['other','0.36.1-4build1','0.36.1-4ubuntu0.2',OSError('secret')]:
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
        def proc_text(pid,name):
            try:return pathlib.Path(f'/proc/{pid}/{name}').read_text()
            except OSError as error:
                if error.errno in (errno.ENOENT,errno.ESRCH):return None
                raise

        def proc_stat(pid):
            raw=proc_text(pid,'stat')
            if raw is None:return None
            fields=raw.rsplit(')',1)[1].split()
            return dict(pid=int(raw.split('(',1)[0]),pgid=int(fields[2]),starttime=int(fields[19]),state=fields[0])

        def original_state(identity):
            current=proc_stat(identity['pid'])
            if current is None:return 'gone',None
            if (current['pid'],current['starttime'])!=(identity['pid'],identity['starttime']):return 'reused',None
            # A change in the original process's group is not evidence that it exited.
            if current['pgid']!=identity['pgid']:return 'group-changed',current
            return ('exited' if current['state'] in ('Z','X','x') else 'live'),current

        def original_diagnostic(identity):
            outcome,current=original_state(identity)
            result=dict(observation=outcome,stat=current)
            if current is None:return result
            # Never collect another process's data after PID reuse. These are
            # bounded kernel fields of the known disposable child only.
            start=proc_stat(identity['pid'])
            if start is None or start['starttime']!=identity['starttime']:return dict(observation='gone-or-reused-during-diagnostic')
            status=proc_text(identity['pid'],'status')
            wchan=proc_text(identity['pid'],'wchan')
            finish=proc_stat(identity['pid'])
            if finish is None or finish['starttime']!=identity['starttime']:return dict(observation='gone-or-reused-during-diagnostic')
            result['stat']=finish
            result['wchan']=None if wchan is None else wchan.strip()[:128]
            result['status']=None if status is None else {key:value.strip()[:128] for line in status.splitlines() if ':' in line for key,value in [line.split(':',1)] if key in ('State','SigPnd','ShdPnd')}
            return result

        real_killpg=os.killpg
        with tempfile.TemporaryDirectory() as d:
            unrelated=subprocess.Popen((sys.executable,'-c','import time;time.sleep(30)'),start_new_session=True)
            try:
                for n,(ending,expected_error) in enumerate((('sys.exit(2)',a.Rejected), ('sys.stderr.write("secret")',a.Rejected), ('sys.stdout.buffer.write(bytes([255]))',UnicodeError))):
                    with self.subTest(ending=ending):
                        pidfile=pathlib.Path(d)/str(n)
                        # Record the child's original kernel identity while the
                        # private leader is still present. Child closes pipes.
                        code=f"import pathlib,subprocess,sys,os,json;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);fields=pathlib.Path('/proc/'+str(p.pid)+'/stat').read_text().rsplit(')',1)[1].split();pathlib.Path({str(pidfile)!r}).write_text(json.dumps(dict(pid=p.pid,pgid=int(fields[2]),starttime=int(fields[19]),leader=os.getpid(),leaderGroup=os.getpgrp())));{ending}"
                        identity=None;pidfd=None;method='stat';kill_result=None;kill_at=None
                        def checked_killpg(group,sig):
                            nonlocal identity,pidfd,method,kill_result,kill_at
                            identity=json.loads(pidfile.read_text())
                            self.assertEqual(identity['leader'],identity['leaderGroup'])
                            self.assertEqual(group,identity['leaderGroup'])
                            self.assertEqual(group,identity['pgid'])
                            self.assertNotEqual(group,unrelated.pid)
                            self.assertNotEqual(group,os.getpgrp())
                            self.assertEqual(sig,signal.SIGKILL)
                            self.assertIsNone(unrelated.poll())
                            self.assertEqual(original_state(identity)[0],'live')
                            # Pin the original child before the real signal. Only
                            # kernel lack of pidfd support permits stat fallback.
                            if hasattr(os,'pidfd_open'):
                                try:pidfd=os.pidfd_open(identity['pid'],0);method='pidfd'
                                except OSError as error:
                                    if error.errno not in (errno.ENOSYS,errno.EOPNOTSUPP):raise
                            self.assertEqual(original_state(identity)[0],'live')
                            kill_at=time.monotonic()
                            try:
                                real_killpg(group,sig)
                                kill_result='sent'
                            except ProcessLookupError:
                                kill_result='ESRCH'
                                raise
                        try:
                            with mock.patch.object(a.os,'killpg',side_effect=checked_killpg) as kill:
                                with self.assertRaises(expected_error):a._d1_capture_process((sys.executable,'-c',code),32,2)
                            # Preserve the original two-second post-rejection
                            # observation window; no retries or extra grace.
                            deadline=time.monotonic()+2
                            self.assertIsNotNone(identity)
                            kill.assert_called_once_with(identity['pgid'],signal.SIGKILL)
                            self.assertIn(kill_result,('sent','ESRCH'))
                            if pidfd is not None:
                                poller=select.poll();poller.register(pidfd,select.POLLIN)
                                ready=False
                                while True:
                                    remaining=deadline-time.monotonic()
                                    events=poller.poll(max(0,int(remaining*1000)))
                                    if events:
                                        self.assertTrue(all(fd==pidfd and mask&(select.POLLIN|select.POLLHUP) and not mask&(select.POLLERR|select.POLLNVAL) for fd,mask in events),events)
                                        ready=True;break
                                    if time.monotonic()>=deadline:break
                                state,_=original_state(identity)
                                exited=ready and state in ('gone','reused','exited')
                            else:
                                while True:
                                    state,_=original_state(identity)
                                    if state in ('gone','reused','exited'):break
                                    remaining=deadline-time.monotonic()
                                    if remaining<=0:break
                                    time.sleep(min(.01,remaining))
                                exited=state in ('gone','reused','exited')
                            evidence=dict(variant=n,identity=identity,method=method,kill=kill_result,elapsedSinceKillMs=round((time.monotonic()-kill_at)*1000,3),exited=exited,diagnostic=original_diagnostic(identity))
                            if not exited or os.environ.get('WF_D1_CLEANUP_DIAGNOSTICS')=='1':print('D1 cleanup evidence '+json.dumps(evidence,sort_keys=True),flush=True)
                            self.assertTrue(exited,evidence)
                            self.assertIsNone(unrelated.poll())
                        finally:
                            if pidfd is not None:
                                os.close(pidfd)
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
