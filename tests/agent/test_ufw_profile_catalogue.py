"""Read-only A1 catalogue regressions; no host UFW or profile files are touched."""
import os
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from test_safe_apply import a, Backend


def profile(name, ports, title='Fixture', description='Synthetic profile'):
    return f'[{name}]\ntitle={title}\ndescription={description}\nports={ports}\n'.encode()



class CatalogueTests(unittest.TestCase):
    def test_numeric_expansion_and_conservative_unavailable_profiles(self):
        files={
            'safe':profile('WF Safe','18080/tcp|18082:18084/udp'),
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
        }
        rows,issues=a.parse_profile_catalogue(files,{22,5443},frozenset({'wf service'}))
        self.assertEqual(issues,[])
        def one(name):return next(r for r in rows if r['name']==name)
        self.assertEqual(one('WF Safe')['numericExpansion'],[
            dict(protocol='tcp',ports=[[18080,18080]],implicitProtocol=False),
            dict(protocol='udp',ports=[[18082,18084]],implicitProtocol=False)])
        self.assertEqual(one('WF Safe')['reasons'],[])
        self.assertEqual(one('WF Safe')['sourceSha256'],a.hashlib.sha256(files['safe']).hexdigest())
        self.assertTrue(all(r['readOnly'] and not r['manageable'] for r in rows))
        for name,reason in [('WF Protected','protected-port'),('WF Broad','broad-ports'),
                            ('WF Named','named-or-unsupported-port'),('WF Implicit','implicit-protocol'),
                            ('WF Overlap','duplicate-or-overlapping-components'),('WF Invalid','implicit-protocol-multiport'),
                            ('WF Noncanonical','noncanonical-ports'),('WF Extra','unsupported-profile-fields'),
                            ('WF Inherited','inherited-defaults'),('WF Service','named-service-collision'),
                            ('WF Duplicate','duplicate-profile-name'),('WF Case','ambiguous-profile-case'),
                            ('wf case','ambiguous-profile-case'),('WF Control','unverified-profile-text')]:
            self.assertIn(reason,one(name)['reasons'],name)
        self.assertIsNone(one('WF Broad')['numericExpansion'])
        self.assertIsNone(one('WF Named')['numericExpansion'])
        self.assertEqual([x['protocol'] for x in one('WF Implicit')['numericExpansion']],['tcp','udp'])
        self.assertEqual(len([r for r in rows if r['name']=='WF Duplicate']),2)
        for malformed in (b'\xff',b'[WF Bad]\nports=18080/tcp\nports=18081/tcp\n',b'\x00'):
            self.assertEqual(a.parse_profile_catalogue({'bad':malformed},set(),frozenset()),([],['malformed-file']))
        rows,issues=a.parse_profile_catalogue({'bad':profile('all','18080/tcp')},set(),frozenset())
        self.assertEqual(rows,[]);self.assertEqual(issues,['unverified-profile-name'])
        rows,_=a.parse_profile_catalogue({'safe':files['safe']},None,None)
        self.assertIn('management-protection-unqualified',rows[0]['reasons']);self.assertIn('service-lookup-unqualified',rows[0]['reasons'])

    def test_descriptor_directory_read_never_follows_symlink_fifo_or_hardlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp);directory=path/'apps';directory.mkdir()
            (directory/'safe').write_bytes(profile('WF Safe','18080/tcp'))
            (path/'outside').write_bytes(profile('WF Outside','18081/tcp'))
            (directory/'symlink').symlink_to(path/'outside')
            os.link(path/'outside',directory/'hardlink')
            os.mkfifo(directory/'fifo')
            (directory/'writable').write_bytes(profile('WF Writable','18082/tcp'));(directory/'writable').chmod(0o666)
            (directory/'oversized').write_bytes(b'x'*(a.PROFILE_MAX_FILE+1))
            (directory/'.hidden').symlink_to(path/'outside')
            (directory/'backup.dpkg-old').write_bytes(b'invalid')
            real_stat,real_fstat=os.stat,os.fstat
            def pretend_root(info):
                return SimpleNamespace(**{k:(0 if k=='st_uid' else getattr(info,k)) for k in (
                    'st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')})
            def fake_stat(*args,**kwargs):return pretend_root(real_stat(*args,**kwargs))
            def fake_fstat(fd):return pretend_root(real_fstat(fd))
            def dirfd(parts):
                self.assertEqual(parts,('etc','ufw','applications.d'))
                return os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            with mock.patch.object(a,'trusted_profile_directory',side_effect=dirfd),mock.patch.object(a.os,'stat',side_effect=fake_stat),mock.patch.object(a.os,'fstat',side_effect=fake_fstat):
                files,issues=a.profile_directory_snapshot()
                self.assertEqual(files,{'safe':profile('WF Safe','18080/tcp')})
                self.assertEqual(issues,['untrusted-or-unreadable-file'])
            # No protected file content or path was returned and fixture unchanged.
            self.assertEqual((path/'outside').read_bytes(),profile('WF Outside','18081/tcp'))
            self.assertTrue((directory/'symlink').is_symlink())

    def test_profile_scan_count_and_aggregate_read_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)
            for name in ('a','b','c'):(path/name).write_bytes(b'x'*10)
            def directory(parts):return os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            with mock.patch.object(a,'trusted_profile_directory',side_effect=directory),mock.patch.object(a,'PROFILE_MAX_TOTAL',22),mock.patch.object(a,'read_trusted_profile_file',return_value=b'x'*10) as read:
                files,issues=a.profile_directory_snapshot()
                self.assertEqual(list(files),['a','b']);self.assertIn('catalogue-size-limit',issues)
                self.assertEqual([x.args[1] for x in read.call_args_list],['a','b'])
                self.assertEqual([x.args[2] for x in read.call_args_list],[10,10])
            with mock.patch.object(a,'trusted_profile_directory',side_effect=directory),mock.patch.object(a,'PROFILE_MAX_DIRECTORY_ENTRIES',2):
                with self.assertRaises(a.Rejected):a.profile_directory_snapshot()
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                # The actual unprivileged scratch owner must not qualify as
                # root-owned production profile content.
                if os.getuid()!=0:
                    with self.assertRaises(a.Rejected):a.read_trusted_profile_file(fd,'a',20)
            finally:os.close(fd)

    def test_catalogue_stable_unavailable_and_read_only_dispatch(self):
        files={'safe':profile('WF Safe','18080/tcp')}
        backend=mock.Mock();backend.rule_version.return_value=a.QUALIFIED_UFW_VERSION
        backend.protected_ports.return_value={22,5443}
        with mock.patch.object(a,'profile_directory_snapshot',return_value=(files,[])),mock.patch.object(a,'observe_profile_services',return_value=((frozenset({'http','www'}),'a'*64),None)),mock.patch.object(a.socket,'getservbyname',side_effect=AssertionError('A1 must never call NSS')):
            result=a.profile_catalogue(backend)
            self.assertTrue(result['available']);self.assertTrue(result['readOnly']);self.assertFalse(result['manageable'])
            self.assertTrue(result['items'][0]['available']);self.assertFalse(result['items'][0]['manageable'])
            self.assertEqual(result['items'][0]['activeRuleStatus'],'not-inspected')
            self.assertEqual(backend.protected_ports.call_args_list,[mock.call(read_only=True),mock.call(read_only=True)])
        with mock.patch.object(a,'profile_directory_snapshot',side_effect=[(files,[]),({'safe':profile('WF Safe','18081/tcp')},[])]),mock.patch.object(a,'observe_profile_services',return_value=((frozenset({'http','www'}),'a'*64),None)),mock.patch.object(a.socket,'getservbyname',side_effect=AssertionError('A1 must never call NSS')):
            changed=a.profile_catalogue(backend)
            self.assertFalse(changed['available']);self.assertEqual(changed['items'],[]);self.assertIsNone(changed['catalogSha256'])
        with mock.patch.object(a,'profile_directory_snapshot',return_value=(files,['untrusted-or-unreadable-file'])),mock.patch.object(a,'observe_profile_services',return_value=((frozenset({'http','www'}),'a'*64),None)),mock.patch.object(a.socket,'getservbyname',side_effect=AssertionError('A1 must never call NSS')):
            uncertain=a.profile_catalogue(backend)
            self.assertFalse(uncertain['available']);self.assertFalse(uncertain['items'][0]['available'])
            self.assertIn('catalogue-unqualified',uncertain['items'][0]['reasons']);self.assertIsNone(uncertain['catalogSha256'])
        backend.rule_version.return_value=a.JAMMY_UFW_VERSION
        with mock.patch.object(a,'profile_directory_snapshot',return_value=(files,[])),mock.patch.object(a,'observe_profile_services',return_value=((frozenset({'www'}),'a'*64),None)):
            jammy=a.profile_catalogue(backend);self.assertTrue(jammy['available']);self.assertEqual(jammy['qualifiedUfwVersion'],a.JAMMY_UFW_VERSION);self.assertEqual(jammy['observedUfwVersion'],a.JAMMY_UFW_VERSION);self.assertNotEqual(jammy['catalogSha256'],result['catalogSha256'])
        with mock.patch.object(a,'profile_directory_snapshot',return_value=(files,[])),mock.patch.object(a,'observe_profile_services',return_value=((frozenset({'www'}),'a'*64),None)),mock.patch.object(backend,'rule_version',side_effect=[a.JAMMY_UFW_VERSION,a.QUALIFIED_UFW_VERSION]):
            changed=a.profile_catalogue(backend);self.assertFalse(changed['available']);self.assertEqual(changed['items'],[]);self.assertIsNone(changed['catalogSha256'])
        backend.rule_version.return_value='0.36.2-7'
        with mock.patch.object(a,'profile_directory_snapshot',side_effect=AssertionError('must not inspect unqualified UFW')):
            self.assertEqual(a.profile_catalogue(backend)['issues'],['unqualified-ufw-version'])
        # The catalogue dispatch itself acquires no rollback lock and never recovers/mutates.
        with tempfile.TemporaryDirectory() as temp:
            manager=a.SafeApply(Backend(),state=pathlib.Path(temp))
            with mock.patch.object(manager,'lock',side_effect=AssertionError('read-only must not lock')),mock.patch.object(manager,'recover',side_effect=AssertionError('read-only must not recover')),mock.patch.object(a,'profile_catalogue',return_value=result):
                self.assertEqual(manager.dispatch('alice',dict(op='firewall-application-profiles',actor='alice')),result)
                with self.assertRaises(a.Rejected):manager.dispatch('alice',dict(op='firewall-application-profiles',actor='alice',path='/etc/shadow'))

    def test_descriptor_services_source_exact_files_aliases_and_fail_closed(self):
        content=b'# service fixture\nhttp 80/tcp www www-http\ndomain 53/udp dns\nother 123/sctp other-alias\n'
        names=a.profile_service_names(content)
        self.assertEqual(names,frozenset({'http','www','www-http','domain','dns','other','other-alias'}))
        rows,_=a.parse_profile_catalogue({'safe':profile('WWW','18080/tcp')},set(),names)
        self.assertIn('named-service-collision',rows[0]['reasons'])
        for bad in (b'',b'http 99999/tcp',b'http invalid/tcp',b'http 80/tcp alias/evil',b'http 80/tcp\x00',b'\xff'):
            with self.assertRaises((a.Rejected,UnicodeError)):a.profile_service_names(bad)
        with mock.patch.object(a,'trusted_profile_directory',return_value=123),mock.patch.object(a.os,'close') as close,mock.patch.object(a,'read_trusted_profile_file',side_effect=[b'services: files\n',content]) as read,mock.patch.object(a.socket,'getservbyname',side_effect=AssertionError('must never call NSS')):
            source,issue=a.profile_services_snapshot()
            self.assertIsNone(issue);self.assertEqual(source[0],names);self.assertEqual(len(source[1]),64)
            self.assertEqual(read.call_args_list,[mock.call(123,'nsswitch.conf',16384),mock.call(123,'services',262144)])
            close.assert_called_once_with(123)
        for config in (b'services: db files\n',b'services: files dns\n',b'services: files\nservices: files\n',b'hosts: files\n'):
            with mock.patch.object(a,'trusted_profile_directory',return_value=123),mock.patch.object(a.os,'close'),mock.patch.object(a,'read_trusted_profile_file',return_value=config) as read:
                self.assertEqual(a.observe_profile_services(),(None,'service-nss-unqualified'))
                read.assert_called_once_with(123,'nsswitch.conf',16384)
        for failure in (OSError('missing'),a.Rejected('untrusted symlink')):
            with mock.patch.object(a,'trusted_profile_directory',return_value=123),mock.patch.object(a.os,'close'),mock.patch.object(a,'read_trusted_profile_file',side_effect=[b'services: files\n',failure]):
                self.assertEqual(a.observe_profile_services(),(None,'service-source-unavailable'))
        with mock.patch.object(a,'trusted_profile_directory',return_value=123),mock.patch.object(a.os,'close'),mock.patch.object(a,'read_trusted_profile_file',side_effect=[b'services: files\n',b'malformed']):
            self.assertEqual(a.observe_profile_services(),(None,'service-source-unavailable'))
        backend=mock.Mock();backend.rule_version.return_value=a.QUALIFIED_UFW_VERSION;backend.protected_ports.return_value={22,5443}
        with mock.patch.object(a,'profile_directory_snapshot',return_value=({'safe':profile('WF Safe','18080/tcp')},[])),mock.patch.object(a,'observe_profile_services',side_effect=[((names,'a'*64),None),((names,'b'*64),None)]):
            result=a.profile_catalogue(backend)
            self.assertFalse(result['available']);self.assertIsNone(result['catalogSha256']);self.assertEqual(result['items'],[])

    def test_read_only_protected_port_observation_never_creates_ssh_runtime(self):
        with mock.patch.object(a.pathlib.Path,'exists',return_value=True),mock.patch.object(a,'ensure_sshd_runtime',side_effect=AssertionError('must not write')),mock.patch.object(a,'run_fixed',side_effect=['port 2222\n','LISTEN 0 128 0.0.0.0:2233 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n']) as run:
            self.assertEqual(a.Backend().protected_ports(read_only=True),{22,5443,2222,2233})
            self.assertEqual(run.call_args_list,[mock.call('/usr/sbin/sshd',['-T']),mock.call('/usr/bin/ss',['-H','-ltnp'])])
