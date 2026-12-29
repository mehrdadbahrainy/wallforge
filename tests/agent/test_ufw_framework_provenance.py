"""P5A0 static provenance: no actual UFW/kernel calls, synthetic observations only."""
import hashlib
import json
import os
import pathlib
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock
from test_safe_apply import a, Backend


def records(version=a.QUALIFIED_UFW_VERSION):
    return (version,tuple((('dir',i),tuple((('file',i,j),slot[4]) for j,slot in enumerate(a.P5A_SLOTS))) for i in range(2)))


def replace_record(observation,side,index,record):
    version,dirs=observation;dirs=list(dirs);identity,entries=dirs[side];entries=list(entries);entries[index]=record;dirs[side]=(identity,tuple(entries));return version,tuple(dirs)


class FrameworkProvenanceTests(unittest.TestCase):
    def inventory(self,first=None,second=None,scope='native-host'):
        first=records() if first is None else first;second=first if second is None else second
        with mock.patch.object(a,'p5a_observation',side_effect=[first,second]) as observe:
            result=a.p5a_framework_inventory(scope)
        self.assertEqual(observe.call_count,2);self.assertIs(observe.call_args_list[0].args[0],observe.call_args_list[1].args[0])
        return result

    def no_rows(self,result):
        self.assertFalse(result['available']);self.assertTrue(all(not x['rows'] for x in result['files']));self.assertEqual(result['effectiveState'],'not-inspected')
        self.assertEqual(result['capabilities'],dict(frameworkWrite=False,icmpWrite=False,sctpWrite=False))

    def test_exact_registry_read_only_and_response_bound(self):
        result=self.inventory();self.assertTrue(result['available']);self.assertEqual(result['observedUfwVersion'],'0.36.2-6')
        self.assertTrue(result['readOnly']);self.assertFalse(result['manageable']);self.assertEqual(result['effectiveState'],'not-inspected')
        self.assertEqual(result['capabilities'],dict(frameworkWrite=False,icmpWrite=False,sctpWrite=False));self.assertEqual(result['issues'],[])
        self.assertEqual([x['status'] for x in result['files']],['verified-stock']*4)
        self.assertEqual([len(x['rows']) for x in result['files']],[24,65,7,6])
        rows=[r for f in result['files'] for r in f['rows']]
        self.assertEqual(len({r['stockId'] for r in rows}),102)
        self.assertTrue(all(r['immutable'] and not r['manageable'] and r['ufwNumber'] is None and r['effectiveState']=='not-inspected' for r in rows))
        self.assertEqual(next(r for r in rows if r['stockId']=='before-v4:input:8')['purpose'],'icmp-echo-request-fallback')
        self.assertEqual(next(r for r in rows if r['stockId']=='before-v6:input:4')['purpose'],'icmpv6-echo-reply')
        self.assertEqual(next(r for r in rows if r['stockId']=='before-v6:input:11')['purpose'],'icmpv6-echo-request-fallback')
        wire=json.dumps(dict(ok=True,data=result),separators=(',',':'))+'\n'
        self.assertLess(len(wire.encode()),32768)
        for slot in a.P5A_SLOTS:self.assertNotIn(slot[4],wire);self.assertNotIn(slot[3],wire)
        self.assertNotIn('/etc/',wire);self.assertNotIn('/usr/',wire)
        self.assertEqual(self.inventory(scope='isolated-container')['scope'],'isolated-container')
        jammy=self.inventory(records(a.JAMMY_UFW_VERSION));self.assertTrue(jammy['available']);self.assertEqual(jammy['observedUfwVersion'],a.JAMMY_UFW_VERSION);self.assertEqual(jammy['files'],result['files'])
        with self.assertRaises(a.Rejected):a.p5a_framework_inventory('arbitrary')
        with mock.patch.object(a,'P5A_ROW_LIMIT',101),self.assertRaises(a.Rejected):self.inventory()
        with mock.patch.object(a,'P5A_RESPONSE_LIMIT',64),self.assertRaises(a.Rejected):self.inventory()

    def test_opaque_or_untrusted_pairs_no_rows_even_equal_custom(self):
        bad=replace_record(records(),0,1,(('file',0,1),'custom-secret-hash'))
        result=self.inventory(bad);self.no_rows(result);self.assertEqual(result['files'][1]['status'],'external-unparsed');self.assertNotIn('custom-secret-hash',str(result))
        same_custom=replace_record(bad,1,1,(('file',1,1),'custom-secret-hash'))
        result=self.inventory(same_custom);self.no_rows(result);self.assertEqual(result['files'][1]['status'],'external-unparsed')
        shipped=replace_record(records(),1,3,(('file',1,3),'changed'))
        result=self.inventory(shipped);self.no_rows(result);self.assertEqual(result['files'][3]['status'],'external-unparsed')
        unavailable=replace_record(records(),0,0,None);result=self.inventory(unavailable);self.no_rows(result);self.assertEqual(result['files'][0]['status'],'unavailable')

    def test_drift_version_or_cross_file_metadata_fail_closed(self):
        for second in (replace_record(records(),0,0,(('same-bytes-new-inode',),a.P5A_SLOTS[0][4])),replace_record(records(),1,3,None),
                       (False,records()[1]),(a.QUALIFIED_UFW_VERSION,(('new-dir',records()[1][0][1]),records()[1][1]))):
            with self.subTest(second=second):
                result=self.inventory(second=second);self.no_rows(result);self.assertEqual(result['issues'],['framework-observation-unstable']);self.assertIsNone(result['observedUfwVersion']);self.assertTrue(all(x['status']=='unavailable' for x in result['files']))
        raced=self.inventory(records(a.QUALIFIED_UFW_VERSION),records(a.JAMMY_UFW_VERSION));self.no_rows(raced);self.assertEqual(raced['issues'],['framework-observation-unstable']);self.assertIsNone(raced['observedUfwVersion'])
        for version in (False,None):
            result=self.inventory(first=(version,records()[1]));self.no_rows(result);self.assertIsNone(result['observedUfwVersion'])
            self.assertEqual(result['issues'],['ufw-version-unavailable' if version is None else 'unqualified-ufw-version'])

    def test_two_complete_fixed_files_and_version_observations(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);paths=[];reads=[]
            def open_dir(parts):paths.append(parts);return os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            def read_file(fd,name,budget):reads.append(name);budget[0]-=1;return (('stable',name),next(s[4] for s in a.P5A_SLOTS if s[3]==name))
            with mock.patch.object(a,'trusted_profile_directory',side_effect=open_dir),mock.patch.object(a,'p5a_file',side_effect=read_file),mock.patch.object(a,'_d1_capture_process',return_value=a.P5A_VERSION_OUTPUT) as command:
                result=a.p5a_framework_inventory('native-host')
            self.assertTrue(result['available']);self.assertEqual(paths,list(a.P5A_DIRECTORIES)*2)
            self.assertEqual(reads,[s[3] for s in a.P5A_SLOTS]*4)
            self.assertEqual(command.call_args_list,[mock.call(a.P5A_VERSION_ARGV,128,2)]*2)
        for version,output in ((a.QUALIFIED_UFW_VERSION,a.P5A_VERSION_OUTPUT),(a.JAMMY_UFW_VERSION,'install ok installed\n0.36.1-4ubuntu0.1\nall\n')):
            with mock.patch.object(a,'_d1_capture_process',return_value=output):self.assertEqual(a.p5a_version(),version)
        for output in ('0.36.2-6','deinstall ok config-files\n0.36.2-6\nall\n','install ok installed\n0.36.2-6\nunknown\n',a.P5A_VERSION_OUTPUT+'raw','install ok installed\n0.36.1-4build1\nall\n','install ok installed\n0.36.1-4ubuntu0.2\nall\n'):
            with mock.patch.object(a,'_d1_capture_process',return_value=output):self.assertFalse(a.p5a_version())

    def test_per_file_and_aggregate_reservation_no_read_on_bad_metadata(self):
        def info(size=10,mode=stat.S_IFREG|0o640,uid=0,nlink=1,ino=2):
            return SimpleNamespace(st_dev=1,st_ino=ino,st_mode=mode,st_uid=uid,st_gid=0,st_nlink=nlink,st_size=size,st_mtime_ns=1,st_ctime_ns=1)
        budget=[11]
        with mock.patch.object(a.os,'stat',return_value=info()),mock.patch.object(a,'p5a_read_file',return_value=b'0123456789') as read:
            self.assertEqual(a.p5a_file(9,'before.rules',budget)[1],hashlib.sha256(b'0123456789').hexdigest());self.assertEqual(budget,[0]);read.assert_called_once_with(9,'before.rules',info())
            self.assertIsNone(a.p5a_file(9,'after.rules',budget));self.assertEqual(read.call_count,1)
        for bad in (info(16385),info(mode=stat.S_IFLNK|0o777),info(mode=stat.S_IFIFO|0o600),info(mode=stat.S_IFREG|0o666),info(uid=1000),info(nlink=2)):
            with mock.patch.object(a.os,'stat',return_value=bad),mock.patch.object(a,'p5a_read_file',side_effect=AssertionError('untrusted file read')):
                self.assertIsNone(a.p5a_file(9,'before.rules',[131072]))
        budget=[11]
        with mock.patch.object(a.os,'stat',side_effect=[info(),info(ino=3)]),mock.patch.object(a,'p5a_read_file',return_value=b'0123456789'):
            self.assertIsNone(a.p5a_file(9,'before.rules',budget));self.assertEqual(budget,[0])
        with mock.patch.object(a.os,'stat',return_value=info()),mock.patch.object(a,'p5a_read_file',side_effect=a.Rejected('raw secret')):
            budget=[11];self.assertIsNone(a.p5a_file(9,'before.rules',budget));self.assertEqual(budget,[0])

    def test_growing_descriptor_has_no_read_ahead_and_reservation_is_not_reused(self):
        # Real temporary descriptors and kernel os.read, with only uid
        # projected to fixture-root when the unit runner is non-root.
        real_stat=os.stat;real_fstat=os.fstat;real_read=os.read
        def trusted(st):
            return SimpleNamespace(**{key:(0 if key=='st_uid' else getattr(st,key)) for key in (
                'st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')})
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);target=root/'before.rules';other=root/'after.rules'
            target.write_bytes(b'1234567890');other.write_bytes(b'abc')
            dfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY);opened=[];requests=[];grew=False
            def stat_file(name,*args,**kw):return trusted(real_stat(name,*args,**kw))
            def fstat_grow(file_fd):
                nonlocal grew
                info=real_fstat(file_fd)
                if not grew:
                    grew=True;opened.append(file_fd)
                    # Growth strictly AFTER real descriptor fstat, before read.
                    with target.open('ab',buffering=0) as writer:writer.write(b'x'*8192)
                return trusted(info)
            def traced_read(file_fd,size):
                chunk=real_read(file_fd,size);requests.append((size,len(chunk)));return chunk
            try:
                budget=[15]
                with mock.patch.object(a.os,'stat',side_effect=stat_file),mock.patch.object(a.os,'fstat',side_effect=fstat_grow),mock.patch.object(a.os,'read',side_effect=traced_read):
                    self.assertIsNone(a.p5a_file(dfd,target.name,budget))
                    self.assertEqual(requests,[(11,11)]);self.assertEqual(budget,[4]);self.assertTrue(grew)
                    with self.assertRaises(OSError):real_fstat(opened[0])
                    self.assertEqual(a.p5a_file(dfd,other.name,budget)[1],hashlib.sha256(b'abc').hexdigest())
                    self.assertEqual(requests,[(11,11),(4,3),(1,0)]);self.assertEqual(budget,[0])
                    self.assertIsNone(a.p5a_file(dfd,other.name,budget));self.assertEqual(sum(n for _,n in requests),14)
            finally:os.close(dfd)

    def test_unbuffered_short_reads_and_error_close(self):
        info=SimpleNamespace(st_dev=1,st_ino=2,st_mode=stat.S_IFREG|0o640,st_uid=0,st_gid=0,st_nlink=1,st_size=5,st_mtime_ns=1,st_ctime_ns=1)
        for chunks,expected in (([b'ab',b'cde',b''],hashlib.sha256(b'abcde').hexdigest()),([b'ab',OSError('read failed')],None),([b'ab',b''],None)):
            with mock.patch.object(a.os,'stat',return_value=info),mock.patch.object(a.os,'fstat',return_value=info),mock.patch.object(a.os,'open',return_value=19),mock.patch.object(a.os,'read',side_effect=chunks) as read,mock.patch.object(a.os,'close') as close:
                budget=[6];result=a.p5a_file(9,'before.rules',budget)
                self.assertEqual(result[1] if result else None,expected);self.assertEqual(budget,[0]);close.assert_called_once_with(19)
                self.assertEqual(read.call_args_list,[mock.call(19,size) for size in ([6,4,1] if expected else [6,4])])

    def test_dispatch_post_authority_rate_limit_and_pending_no_lock(self):
        with tempfile.TemporaryDirectory() as td:
            now=[0.0];manager=a.SafeApply(Backend(),pathlib.Path(td),clock=lambda:now[0]);manager.journal.write_bytes(b'pending fixture')
            with mock.patch.object(manager,'lock',side_effect=AssertionError('must not acquire rollback lock')),mock.patch.object(manager,'recover',side_effect=AssertionError('must not recover')),mock.patch.object(a,'p5a_framework_inventory',return_value={'readOnly':True}) as read,mock.patch.object(a,'authorize_actor') as auth:
                req=dict(op='firewall-framework-provenance',actor='alice')
                with self.assertRaises(a.Rejected):manager.dispatch('alice',dict(req,path='/etc/shadow'))
                self.assertEqual(manager.dispatch('alice',req),{'readOnly':True});read.assert_called_once_with('native-host');auth.assert_called_once_with('alice')
                with self.assertRaises(a.Rejected):manager.dispatch('alice',req)
                now[0]=4;auth.side_effect=a.Rejected('role revoked')
                with self.assertRaises(a.Rejected):manager.dispatch('alice',req)
                self.assertEqual(read.call_count,2);self.assertEqual(manager.journal.read_bytes(),b'pending fixture')
                self.assertEqual(list(pathlib.Path(td).iterdir()),[manager.journal])

if __name__=='__main__':unittest.main()
