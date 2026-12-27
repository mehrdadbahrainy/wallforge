#!/usr/bin/env python3
"""Signed disposable fixture repository. Never run on a developer/production host."""
import argparse
import gzip
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import time

def run(*args,check=True,**kw):
    return subprocess.run(args,capture_output=True,text=True,check=check,
                          env={**os.environ,'LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'},**kw)

def evidence(label):print('PASS '+label,flush=True)

class Repo:
    def __init__(self):
        self.base=pathlib.Path(tempfile.mkdtemp(prefix='wf-apt-fixture-',dir='/var/tmp'))
        self.base.chmod(0o755)
        self.repo=self.base/'repo';self.repo.mkdir(mode=0o755)
        self.key=self.base/'key';self.key.mkdir(mode=0o700)
        self.pub=pathlib.Path('/etc/apt/keyrings/wf-transaction-fixture.gpg')
        self.source=pathlib.Path('/etc/apt/sources.list.d/wf-transaction-fixture.list')
        self.pin=pathlib.Path('/etc/apt/preferences.d/wf-transaction-fixture')
        self.sentinel=pathlib.Path('/var/tmp/wf-fixture-interrupt-started')
        assert not any(p.exists() for p in (self.pub,self.source,self.pin,self.sentinel)), 'Fixture artifacts already exist'
        run('apt-get','update','-qq')
        run('apt-get','install','-y','--no-install-recommends','apt-utils','dpkg-dev','gnupg','python3-apt')
        run('gpg','--batch','--homedir',str(self.key),'--pinentry-mode','loopback','--passphrase','',
            '--quick-generate-key','WallForge Disposable Fixture <fixture@invalid.example>','ed25519','sign','0')
        binary=subprocess.check_output(['gpg','--batch','--homedir',str(self.key),'--export'])
        self.pub.parent.mkdir(mode=0o755,exist_ok=True)
        self.pub.write_bytes(binary);self.pub.chmod(0o644)
        self.source.write_text(f'deb [signed-by={self.pub}] file:{self.repo} ./\n')


    def make(self,name,version,depends=None,conflicts=None,postinst=None):
        d=self.base/f'{name}-{version}'
        debian=d/'DEBIAN';debian.mkdir(parents=True)
        control=f'Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: WallForge Fixture <fixture@invalid.example>\nDescription: Disposable WallForge signed fixture\nPriority: optional\nSection: misc\n'
        if depends:control+=f'Depends: {depends}\n'
        if conflicts:control+=f'Conflicts: {conflicts}\n'
        (debian/'control').write_text(control)
        if postinst:
            script=debian/'postinst';script.write_text('#!/bin/sh\nset -eu\n'+postinst+'\n');script.chmod(0o755)
        payload=d/'usr/share'/name;payload.mkdir(parents=True);(payload/'version.txt').write_text(version+'\n')
        run('dpkg-deb','--build','--root-owner-group',str(d),str(self.repo/f'{name}_{version}_all.deb'))

    def publish(self):
        time.sleep(1.1) # Fresh signed Release timestamp for deterministic metadata drift tests.
        pkg=run('apt-ftparchive','packages','.',cwd=self.repo).stdout
        (self.repo/'Packages').write_text(pkg)
        (self.repo/'Packages.gz').write_bytes(gzip.compress(pkg.encode(),mtime=0))
        for name in ('Release','InRelease','Release.gpg'):
            (self.repo/name).unlink(missing_ok=True)
        release=run('apt-ftparchive','-o','APT::FTPArchive::Release::Origin=WallForgeFixture',
                    '-o','APT::FTPArchive::Release::Label=WallForgeFixture',
                    '-o','APT::FTPArchive::Release::Suite=stable','-o','APT::FTPArchive::Release::Codename=stable',
                    'release','.',cwd=self.repo).stdout
        (self.repo/'Release').write_text(release)
        run('gpg','--batch','--yes','--homedir',str(self.key),'--pinentry-mode','loopback','--passphrase','',
            '--clearsign','--output',str(self.repo/'InRelease'),str(self.repo/'Release'))
        run('apt-get','-o','Acquire::AllowInsecureRepositories=false','-o','APT::Get::AllowUnauthenticated=false','update','-qq')

    def initial(self):
        # All-upgrade test affects only isolated fixture packages.
        self.pin.write_text('Package: *\nPin: release o=Ubuntu\nPin-Priority: -1\n')
        self.make('wf-fixture-app','1.0',depends='wf-fixture-dep (= 1.0)')
        self.make('wf-fixture-dep','1.0')
        for n in ('wf-fixture-all','wf-fixture-held','wallforge-fixture-protected','wf-fixture-stale','wf-fixture-lock'):
            self.make(n,'1.0')
        self.publish()
        run('apt-get','install','-y','--no-remove','--no-install-recommends','wf-fixture-held=1.0','wallforge-fixture-protected=1.0')
        run('apt-mark','hold','wf-fixture-held')

    def updates(self):
        self.make('wf-fixture-app','2.0',depends='wf-fixture-dep (= 2.0)')
        self.make('wf-fixture-dep','2.0')
        for n in ('wf-fixture-all','wf-fixture-held','wallforge-fixture-protected','wf-fixture-stale','wf-fixture-lock'):
            self.make(n,'2.0')
        self.make('wf-fixture-conflict','1.0',conflicts='wf-fixture-app')
        self.make('wf-fixture-fail','1.0',postinst='exit 42')
        self.make('wf-fixture-interrupt','1.0',postinst=f'touch {self.sentinel}\nsleep 120')
        self.publish()

    def cleanup(self):
        # Only known test fixture identities inside the disposable lab.
        names=['wf-fixture-app','wf-fixture-dep','wf-fixture-all','wf-fixture-held','wallforge-fixture-protected',
               'wf-fixture-stale','wf-fixture-lock','wf-fixture-conflict','wf-fixture-fail','wf-fixture-interrupt']
        run('apt-mark','unhold','wf-fixture-held',check=False)
        for name in names:
            if run('dpkg-query','-W',name,check=False).returncode==0:
                run('dpkg','--remove',name,check=False)
        self.sentinel.unlink(missing_ok=True)
        for p in (self.source,self.pin,self.pub):p.unlink(missing_ok=True)
        run('gpgconf','--homedir',str(self.key),'--kill','gpg-agent',check=False)
        shutil.rmtree(self.base)
        run('apt-get','update','-qq',check=False)

def module(path):
    spec=importlib.util.spec_from_file_location('apt_transactions',path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def installed(name):
    result=run('dpkg-query','-W','-f=${Status}\t${Version}',name,check=False)
    if result.returncode==0:
        status,version=result.stdout.split('\t',1)
        if status in ('install ok installed','hold ok installed'):return version
    return None

def direct_test(path):
    # This engine-only test runs in a disposable CI Docker container, no systemd/host access.
    assert os.geteuid()==0 and pathlib.Path('/.dockerenv').exists() and os.environ.get('WALLFORGE_APT_ENGINE_DISPOSABLE')=='1'
    m=module(path);repo=Repo()
    def plan(op,names,selection='selected'):
        req=dict(operation=op,selection=selection,packages=names)
        result=m.query(dict(kind='plan',request=req))
        return result,req
    def apply(result,req):
        assert result['public']['canConfirm'],result
        return m.apply_verified(dict(request=req,fingerprint=result['fingerprint'],
                                     changes=result['public']['changes'],expiresEpoch=time.time()+120))
    try:
        # Fixed historical initial installs are distinct from generalized protected plans.
        # This ordinary disposable Ubuntu container has no host network/admin capabilities.
        for name in ('ufw','openssh-server'):
            assert installed(name) is None
            before=run('dpkg-query','-W','-f=${binary:Package}\t${Version}\n').stdout.splitlines()
            before=dict(row.split('\t',1) for row in before if '\t' in row)
            try:
                m.legacy_initial(name)
                assert installed(name) is not None
                evidence(f'actual named signed initial {name} installation with fresh-only dependency graph')
            except m.PlanRejected as exc:
                assert installed(name) is None
                evidence(f'actual named initial {name} safely blocked: {exc}')
            after=run('dpkg-query','-W','-f=${binary:Package}\t${Version}\n').stdout.splitlines()
            after=dict(row.split('\t',1) for row in after if '\t' in row)
            assert all(after.get(pkg)==ver for pkg,ver in before.items()),'Legacy initial install changed an existing package'
        repo.initial()
        p,r=plan('install',['wf-fixture-app','wf-fixture-all'])
        assert any(c['name']=='wf-fixture-dep' and not c['requested'] for c in p['public']['changes'])
        assert all('WallForgeFixture' in c['origin'] for c in p['public']['changes'])
        apply(p,r)
        assert installed('wf-fixture-app')=='1.0' and installed('wf-fixture-dep')=='1.0' and installed('wf-fixture-all')=='1.0'
        evidence('actual signed fixture installation and reviewed transitive dependency')
        stale,req=plan('install',['wf-fixture-stale'])
        repo.updates()
        try:apply(stale,req);raise AssertionError('stale plan was applied')
        except m.PlanRejected:assert installed('wf-fixture-stale') is None
        evidence('actual metadata drift blocked before mutation')
        p,r=plan('upgrade',['wf-fixture-app']);apply(p,r)
        assert installed('wf-fixture-app')=='2.0' and installed('wf-fixture-dep')=='2.0'
        p,_=plan('install',['wf-fixture-conflict'])
        assert not p['public']['canConfirm'],p
        p,r=plan('upgrade',[],'all')
        assert p['public']['canConfirm'],p
        blocked={x['name'] for x in p['public']['blocked']}
        assert {'wf-fixture-held','wallforge-fixture-protected'}<=blocked
        assert p['public']['requested']==['wf-fixture-all'],p
        apply(p,r)
        assert installed('wf-fixture-all')=='2.0' and installed('wf-fixture-held')=='1.0' and installed('wallforge-fixture-protected')=='1.0'
        evidence('actual selected and all eligible updates; protected/held/conflict excluded')
        p,r=plan('install',['wf-fixture-fail'])
        failed=False
        try:apply(p,r)
        except Exception:failed=True
        assert failed and installed('wf-fixture-fail') is None and run('dpkg','--audit').stdout.strip()
        evidence('actual maintainer-script failure leaves honest unfinished dpkg state; no rollback claim')
    finally:repo.cleanup()

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('module',type=pathlib.Path)
    direct_test(parser.parse_args().module)
