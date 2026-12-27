#!/usr/bin/python3
"""Root-owned APT transaction planner. Resolve from local signed metadata; never shell user input."""
import datetime
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import time

NAME = re.compile(r'[a-z0-9][a-z0-9+.-]{1,127}\Z')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+:~\-]{0,199}\Z')
DIGEST = re.compile(r'[0-9a-fA-F]{64}\Z')
MAX_SELECTED = 100
MAX_CHANGES = 200
MAX_INVENTORY = 10000
MAX_OUTPUT = 400000
RESTART_RISK = ('Package maintainer scripts may alter configuration, start/restart services or require reboot. '
                'Existing local configuration is retained where dpkg offers a choice. '
                'No universal rollback is possible; use staging and out-of-band maintenance access.')
WARNING = ('Only the exact reviewed candidate/dependency graph from configured signed repositories may run. '
           'Local APT indexes are not refreshed by this action. Held, critical, removals/downgrades and '
           'unverified origins are blocked; independent package operations may invalidate a plan.')
PROTECTED = re.compile(
    r'^(?:wallforge(?:-|$)|linux(?:-|$)|grub(?:-|$)|shim(?:-|$)|initramfs(?:-|$)|'
    r'systemd(?:-|$)|libsystemd(?:-|$)|udev(?:-|$)|libudev(?:-|$)|'
    r'openssh(?:-|$)|ssh(?:-|$)|sudo(?:-|$)|ufw(?:-|$)|iptables(?:-|$)|'
    r'ip6tables(?:-|$)|nftables(?:-|$)|libnft|libxtables|libip[46]tc|libnetfilter|libnfnetlink|'
    r'iproute2(?:-|$)|netplan(?:-|$)|network-manager(?:-|$)|networkd(?:-|$)|'
    r'docker(?:-|$)|containerd(?:-|$)|runc(?:-|$)|apache2(?:-|$)|caddy(?:-|$)|haproxy(?:-|$)|traefik(?:-|$)|socat(?:-|$)|'
    r'apt(?:-|$)|libapt|dpkg(?:-|$)|libdpkg|'
    r'libc6(?:-|$)|libc-bin(?:-|$)|libc-dev|libpam|pam(?:-|$)|'
    r'passwd(?:-|$)|login(?:-|$)|libssl|openssl(?:-|$)|ca-certificates(?:-|$)|'
    r'python3(?:\.|-|$)|libpython3|libicu|libgssapi|libkrb5|libk5crypto|'
    r'libgcc|libstdc\+\+|zlib1g(?:-|$)|dotnet(?:-|$)|aspnetcore(?:-|$)|'
    r'dbus(?:-|$)|libdbus|init(?:-|$)|base-files(?:-|$)|base-passwd(?:-|$)|'
    r'util-linux(?:-|$)|mount(?:-|$)|libmount|libblkid|libuuid|libcap|'
    r'libapparmor|apparmor(?:-|$)|selinux(?:-|$)|libselinux|'
    r'cron(?:-|$)|unattended-upgrades(?:-|$))')
INSECURE_SOURCE = re.compile(r'(?i)\b(?:trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)\s*(?:=|:)\s*(?:yes|true|1)\b|\bcheck-valid-until\s*(?:=|:)\s*(?:no|false|0)\b')
UNSAFE_CONFIG = ('APT::Get::AllowUnauthenticated','Acquire::AllowInsecureRepositories',
                 'Acquire::AllowDowngradeToInsecureRepositories','Acquire::AllowWeakRepositories',
                 'APT::Get::Allow-Downgrades','APT::Get::Allow-Remove-Essential',
                 'APT::Get::Allow-Change-Held-Packages','APT::Get::Force-Yes')


class PlanRejected(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PlanRejected(message)


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')


def normalize(request):
    require(isinstance(request,dict) and set(request)=={'operation','selection','packages'},'Invalid package plan fields.')
    op,selection,names=request['operation'],request['selection'],request['packages']
    require(op in ('install','upgrade') and selection in ('selected','all'), 'Invalid package operation or selection.')
    require(isinstance(names,list) and len(names)<=MAX_SELECTED, 'Select at most 100 package names.')
    require(all(isinstance(n,str) and NAME.fullmatch(n) for n in names),'Invalid package name; exact APT package names only.')
    require(len(names)==len(set(names)), 'Duplicate package selection.')
    require((selection=='all' and op=='upgrade' and not names) or (selection=='selected' and bool(names)),
            'Select package names, or explicitly preview all eligible installed updates.')
    return {'operation':op,'selection':selection,'packages':sorted(names)}


def protected_name(name, record, essential=False):
    return bool(PROTECTED.match(name) or essential
        or str(record.get('Priority','')).lower() in ('required','important')
        or str(record.get('Essential','')).lower()=='yes'
        or str(record.get('Protected','')).lower()=='yes')


def source_paths():
    root=pathlib.Path('/etc/apt')
    result=[]
    for p in (root/'sources.list',root/'preferences',root/'apt.conf'):
        if p.exists() or p.is_symlink():result.append(p)
    for dirname,patterns in (('sources.list.d',('*.list','*.sources')),
                              ('preferences.d',('*',)),('apt.conf.d',('*',))):
        for pattern in patterns:
            result.extend(p for p in (root/dirname).glob(pattern) if p.is_file() or p.is_symlink())
    for p in (root/'trusted.gpg',):
        if p.exists() or p.is_symlink():result.append(p)
    for keydir in (root/'trusted.gpg.d',root/'keyrings',pathlib.Path('/usr/share/keyrings')):
        result.extend(p for p in keydir.glob('*') if p.is_file() or p.is_symlink())
    return sorted(set(result))


def config_fingerprint():
    digest=hashlib.sha256()
    for p in source_paths():
        info=p.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022 and info.st_size<=1024*1024,
                'APT source/configuration file is not trusted; inspect locally.')
        data=p.read_bytes()
        if 'sources.list' in str(p):
            content='\n'.join(line for line in data.decode('utf-8',errors='strict').splitlines() if not line.lstrip().startswith('#'))
            require(not INSECURE_SOURCE.search(content),'Insecure APT source trust override; inspect local source configuration.')
        digest.update(str(p).encode()+b'\0'+hashlib.sha256(data).digest())
    indexes=[]
    for p in sorted(pathlib.Path('/var/lib/apt/lists').iterdir()):
        if not any(t in p.name for t in ('_Packages','_InRelease','_Release')):continue
        info=p.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,
                'Untrusted APT index file; inspect locally.')
        indexes.append((p.name,info.st_size,info.st_mtime_ns,info.st_ino))
    require(indexes and any('_Packages' in entry[0] for entry in indexes),
            'No local APT package indexes; refresh signed metadata locally.')
    digest.update(json.dumps(indexes,separators=(',',':')).encode())
    for name in ('/var/lib/dpkg/status','/var/lib/apt/extended_states'):
        p=pathlib.Path(name)
        if p.exists():
            info=p.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022 and info.st_size<=32*1024*1024,
                    'Untrusted or oversized package status file.')
            digest.update(name.encode()+hashlib.sha256(p.read_bytes()).digest())
    return digest.hexdigest()


def apt_setup():
    import apt
    import apt_pkg
    cfg=apt_pkg.config
    # The reviewed trust/status/index paths must match what APT actually reads.
    # Alternative roots or executable overrides need out-of-band maintenance.
    for key,expected,kind in (
        ('Dir::Etc::sourcelist','/etc/apt/sources.list','file'),
        ('Dir::Etc::sourceparts','/etc/apt/sources.list.d','dir'),
        ('Dir::Etc::preferences','/etc/apt/preferences','file'),
        ('Dir::Etc::preferencesparts','/etc/apt/preferences.d','dir'),
        ('Dir::Etc::trusted','/etc/apt/trusted.gpg','file'),
        ('Dir::Etc::trustedparts','/etc/apt/trusted.gpg.d','dir'),
        ('Dir::State::status','/var/lib/dpkg/status','file'),
        ('Dir::State::lists','/var/lib/apt/lists','dir'),
        ('Dir::Bin::dpkg','/usr/bin/dpkg','file')):
        value=cfg.find_file(key) if kind=='file' else cfg.find_dir(key)
        # Some APT builds leave the binary path implicit; standard dpkg is then used.
        require((key in ('Dir::Bin::dpkg','Dir::Etc::trusted','Dir::Etc::preferences') and not value) or os.path.normpath(value)==expected,
                'Nonstandard APT state/source/trust/executable paths require local maintenance.')
    require(cfg.find('APT::Architecture')=='amd64','Unsupported package architecture.')
    for key in UNSAFE_CONFIG:
        require(not cfg.find_b(key,False),'Unsafe APT configuration override; inspect locally.')
        cfg.set(key,'false')
    require(cfg.find_b('Acquire::Check-Valid-Until',True),'APT signature validity-date checking disabled; inspect locally.')
    cfg.set('Acquire::Check-Valid-Until','true')
    cfg.set('APT::Install-Recommends','false')
    cfg.set('APT::Install-Suggests','false')
    cfg.set('APT::Get::no-remove','true')
    cfg.set('Dir::Cache::pkgcache','')
    cfg.set('Dir::Cache::srcpkgcache','')
    # Preserve existing local conffiles rather than silently replacing them.
    opts=cfg.value_list('DPkg::Options')
    require(all(v in ('--force-confold','--force-confdef') for v in opts),
            'Custom dpkg options require local maintenance.')
    cfg.clear('DPkg::Options')
    cfg.set('DPkg::Options::','--force-confold')
    os.environ['DEBIAN_FRONTEND']='noninteractive'
    return apt,apt_pkg


def held_names():
    result=subprocess.run(['/usr/bin/apt-mark','showhold'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,timeout=10,check=False,env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
    require(result.returncode==0 and len(result.stdout)<=100000,'Unable to establish held packages.')
    return {line.split(':',1)[0] for line in result.stdout.decode('utf-8').splitlines()}


def clean_dpkg():
    result=subprocess.run(['/usr/bin/dpkg','--audit'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,timeout=10,check=False,env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
    require(result.returncode==0 and not result.stdout.strip() and not result.stderr.strip(),
            'dpkg reports unfinished or broken work; inspect local recovery before planning changes.')


def candidate_trust(v):
    require(v is not None and VERSION.fullmatch(v.version),'No verified candidate version.')
    record=v.record
    digest=record.get('SHA256','')
    require(isinstance(digest,str) and DIGEST.fullmatch(digest),'Candidate does not contain a verified package digest.')
    origins=[o for o in v.origins if o.archive!='now']
    require(origins and all(o.trusted for o in origins),'Candidate is not exclusively from verified signed APT metadata.')
    # Repository label/archive/component only: do not expose credentials, paths or private URLs.
    def clean(s):
        return re.sub(r'[^A-Za-z0-9 ._+\-]','?',str(s or ''))[:80]
    labels=sorted(set('/'.join(filter(None,(clean(o.origin),clean(o.archive),clean(o.component)))) for o in origins))
    require(any(labels),'Candidate repository origin label unavailable.')
    return ', '.join(labels)[:400],digest.lower()


def package_reason(pkg,held,apt_pkg,operation=None):
    if not pkg or not NAME.fullmatch(pkg.name):return 'Unknown or unsupported package name.'
    if pkg.name in held:return 'Package is held; change it through local maintenance.'
    if pkg.candidate is None:return 'No available APT candidate.'
    if pkg.candidate.architecture not in ('all',apt_pkg.config.find('APT::Architecture')):
        return 'Foreign-architecture package requires local maintenance.'
    if protected_name(pkg.name,pkg.candidate.record,pkg.essential) or (pkg.installed and protected_name(pkg.name,pkg.installed.record,pkg.essential)):
        return 'Protected platform, management, firewall, network or essential package; local maintenance required.'
    if pkg.name=='nginx' or pkg.name.startswith('nginx-') or pkg.name.startswith('libnginx-mod-'):
        # Do not let a package update disrupt an existing WallForge nginx management reverse proxy.
        if pathlib.Path('/usr/sbin/nginx').exists():
            result=subprocess.run(['/usr/sbin/nginx','-T'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
            if result.returncode!=0 or len(result.stdout)+len(result.stderr)>1000000:
                return 'Unable to verify nginx is not a management reverse proxy.'
            if re.search(rb'(?<![0-9])544[34](?![0-9])',result.stdout+result.stderr):
                return 'Nginx references a protected management port; local maintenance required.'
    if operation=='install' and pkg.installed is not None:return 'Package is already installed.'
    if operation=='upgrade' and (pkg.installed is None or apt_pkg.version_compare(pkg.candidate.version,pkg.installed.version)<=0):
        return 'Package does not have a newer candidate.'
    try:candidate_trust(pkg.candidate)
    except PlanRejected as e:return str(e)
    return None


def inventory(cache,held,apt_pkg):
    rows=[]
    for pkg in cache:
        if not pkg.installed or not pkg.candidate or apt_pkg.version_compare(pkg.candidate.version,pkg.installed.version)<=0:continue
        if not NAME.fullmatch(pkg.name):continue # qualified foreign architecture: local maintenance
        reason=package_reason(pkg,held,apt_pkg,'upgrade')
        rows.append(dict(name=pkg.name,installedVersion=pkg.installed.version,candidateVersion=pkg.candidate.version,
                         eligible=reason is None,blockedReason=reason))
        require(len(rows)<=MAX_INVENTORY,'Too many installed updates; inspect local APT.')
    return sorted(rows,key=lambda r:r['name'])


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def public_plan(requested,blocked,changes,download=None,disk=None,can=False):
    return dict(operation=None,requested=requested,changes=changes,blocked=blocked,
                downloadBytes=download,additionalDiskBytes=disk,restartRisk=RESTART_RISK,warning=WARNING,
                canConfirm=can,planId=None,expiresAtUtc=None)


def resolve(cache,apt_pkg,request,held,metadata):
    request=normalize(request);op=request['operation'];chosen=[];blocked=[]
    if request['selection']=='all':
        rows=inventory(cache,held,apt_pkg)
        chosen=[r['name'] for r in rows if r['eligible']]
        blocked=[dict(name=r['name'],reason=r['blockedReason']) for r in rows if not r['eligible']]
        if len(blocked)>200:
            p=public_plan([], [dict(name='all',reason='More than 200 blocked packages; choose a smaller selected transaction.')], [],can=False);p['operation']=op;return p,None
        if len(chosen)>MAX_SELECTED:
            p=public_plan([], [dict(name='all',reason=f'{len(chosen)} eligible packages exceed the 100-package transaction limit; choose a smaller selected transaction. No subset was silently selected.')], [],can=False);p['operation']=op;return p,None
    else:
        for name in request['packages']:
            pkg=cache[name] if name in cache else None
            reason=package_reason(pkg,held,apt_pkg,op)
            if reason:blocked.append(dict(name=name,reason=reason))
            else:chosen.append(name)
        if blocked:
            p=public_plan(request['packages'],blocked,[],can=False);p['operation']=op;return p,None
    if not chosen:
        p=public_plan(chosen,blocked,[],can=False);p['operation']=op;return p,None
    try:
        # Mark the exact selected current candidate versions; dependency resolver is the same
        # python-apt engine later committing the revalidated cache under APT's system lock.
        require(cache.broken_count==0,'APT reports broken dependencies; local recovery required.')
        requested_set=set(chosen)
        for name in chosen:
            pkg=cache[name]
            pkg.mark_install(auto_fix=True,auto_inst=True,from_user=pkg.installed is None)
        require(cache.broken_count==0,'APT cannot resolve selected packages without broken dependencies.')
        graph=[];internal=[]
        for pkg in cache.get_changes():
            require(len(graph)<MAX_CHANGES,'Dependency graph exceeds 200 packages; choose a smaller transaction.')
            require(not pkg.marked_delete and not pkg.marked_downgrade and not pkg.marked_reinstall,
                    'Implicit remove, downgrade or reinstall is not allowed.')
            reason=package_reason(pkg,held,apt_pkg)
            require(reason is None,f'{pkg.name}: {reason}')
            cand=pkg.candidate;old=pkg.installed.version if pkg.installed else None
            require(not old or apt_pkg.version_compare(cand.version,old)>0,'Unreviewed same-version or downgrade operation.')
            origin,digest=candidate_trust(cand)
            item=dict(name=pkg.name,action='upgrade' if old else 'install',installedVersion=old,
                      candidateVersion=cand.version,origin=origin,requested=pkg.name in requested_set)
            graph.append(item);internal.append({**item,'sha256':digest,'architecture':cand.architecture})
        graph.sort(key=lambda i:i['name']);internal.sort(key=lambda i:i['name'])
        require(graph and all(any(x['name']==n for x in graph) for n in chosen),'APT did not mark every requested package for a change.')
        d=cache.required_download;space=cache.required_space
        p=public_plan(chosen,blocked,graph,int(d) if d>=0 else None,int(space),can=True);p['operation']=op
        # Bind entire requested+implicit graph, package digests, configuration/status/index evidence.
        return p,fingerprint(dict(request=request,metadata=metadata,changes=internal,blocked=blocked))
    except (PlanRejected,ValueError,TypeError,KeyError) as e:
        msg=str(e) if isinstance(e,PlanRejected) else 'APT could not resolve a bounded safe transaction; inspect locally.'
        p=public_plan(chosen,[dict(name='transaction',reason=msg)]+(blocked if len(blocked)<200 else []),[],can=False);p['operation']=op
        return p,None


def query(payload):
    require(isinstance(payload,dict) and payload.get('kind') in ('list','plan'),'Invalid APT query.')
    apt,apt_pkg=apt_setup()
    before=config_fingerprint();cache=apt.Cache(memonly=True);held=held_names()
    if payload['kind']=='list':
        require(set(payload)=={'kind','q','limit','offset'},'Invalid package list fields.')
        q,limit,offset=payload['q'],payload['limit'],payload['offset']
        require(isinstance(q,str) and len(q)<=64 and (not q or re.fullmatch(r'[a-zA-Z0-9+.-]+',q)), 'Invalid package search.')
        require(type(limit) is int and 1<=limit<=100 and type(offset) is int and 0<=offset<=10000,'Invalid package pagination.')
        rows=[r for r in inventory(cache,held,apt_pkg) if q.lower() in r['name']]
        result=dict(items=rows[offset:offset+limit],observedAtUtc=now_utc(),readOnly=False,total=len(rows),
                    nextOffset=offset+limit if offset+limit<len(rows) else None)
    else:
        require(set(payload)=={'kind','request'},'Invalid package plan query fields.')
        clean_dpkg()
        p,fp=resolve(cache,apt_pkg,payload['request'],held,before)
        result=dict(public=p,fingerprint=fp)
    require(before==config_fingerprint(),'Local package metadata changed while reading; retry.')
    return result


def verify_versions(changes):
    names=[item['name'] for item in changes if NAME.fullmatch(item['name'])]
    observed={}
    if names:
        proc=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Status}\t${Version}\n',*names],stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=False,
                            env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
        # dpkg-query may return nonzero for missing packages yet still describe other rows.
        require(len(proc.stdout)<=200000,'Package verification output exceeds limit.')
        for line in proc.stdout.decode('utf-8',errors='replace').splitlines():
            fields=line.split('\t')
            if len(fields)!=3:continue
            name,status,version=fields;name=name.split(':',1)[0]
            if name in names and status in ('install ok installed','hold ok installed') and VERSION.fullmatch(version):observed[name]=version
    return [{**item,'observedVersion':observed.get(item['name']),
             'verification':'matched' if observed.get(item['name'])==item['candidateVersion'] else 'unverified'}
            for item in changes]


def apply_verified(job):
    """Same marked graph under actual APT frontend lock and repository index lock."""
    apt,apt_pkg=apt_setup()
    require(job.get('fingerprint') and job.get('expiresEpoch',0)>time.time(),'Package plan expired; preview again.')
    with apt_pkg.FileLock('/var/lib/apt/lists/lock'), apt_pkg.SystemLock():
        require(job['expiresEpoch']>time.time(),'Package plan expired while waiting for APT locks; preview again.')
        before=config_fingerprint()
        clean_dpkg()
        cache=apt.Cache(memonly=True);held=held_names()
        p,fp=resolve(cache,apt_pkg,job['request'],held,before)
        require(p['canConfirm'] and fp==job['fingerprint'] and p['changes']==job['changes'],
                'Package candidate, dependency graph or metadata changed; preview again.')
        require(before==config_fingerprint(),'Local package metadata changed during revalidation; preview again.')
        require(job['expiresEpoch']>time.time(),'Package plan expired during revalidation; preview again.')
        require(cache.broken_count==0 and not any(x.marked_delete or x.marked_downgrade or x.marked_reinstall for x in cache.get_changes()),
                'APT plan drifted; no removal, downgrade or reinstall allowed.')
        # Commit precisely the already marked cache, not a second CLI resolver invocation.
        # APT frontend lock stays held across fetch and commit; APT itself handles dpkg inner lock.
        require(cache.commit(allow_unauthenticated=False),'APT did not complete successfully; inspect local dpkg state.')
    clean_dpkg()
    result=verify_versions(job['changes'])
    require(all(x['verification']=='matched' for x in result),'Package changes could not be fully verified; inspect local dpkg state.')
    return result


LEGACY_INITIAL = ('ufw','openssh-server','nginx')


def resolve_legacy_initial(cache,apt_pkg,name,held):
    """Fixed historic initial installation only; NOT accessible through generalized plans."""
    require(isinstance(name,str) and name in LEGACY_INITIAL,'Package not in fixed initial-install list.')
    require(name in cache and cache[name].installed is None,'Fixed package must be absent; no upgrade or reinstall.')
    require(cache.broken_count==0,'APT reports broken dependencies; local recovery required.')
    pkg=cache[name]
    require(name not in held,'Fixed package is held; local maintenance required.')
    candidate_trust(pkg.candidate)
    pkg.mark_install(auto_fix=True,auto_inst=True,from_user=True)
    require(cache.broken_count==0,'APT cannot resolve fixed initial installation.')
    graph=[]
    for changed in cache.get_changes():
        # Historic fixed initial installs may need new signed dependencies (e.g. SSH client).
        # Never change an existing package, even a noncritical dependency; never remove.
        require(len(graph)<MAX_CHANGES and NAME.fullmatch(changed.name),'Fixed initial dependency graph is oversized or unsupported.')
        require(changed.name not in held and changed.installed is None and not changed.marked_delete
                and not changed.marked_downgrade and not changed.marked_reinstall,
                'Fixed initial installation would change an existing or held package; local maintenance required.')
        require(changed.candidate and changed.candidate.architecture in ('all',apt_pkg.config.find('APT::Architecture')),
                'Fixed initial dependency architecture requires local maintenance.')
        origin,digest=candidate_trust(changed.candidate)
        graph.append(dict(name=changed.name,action='install',installedVersion=None,candidateVersion=changed.candidate.version,
                          origin=origin,requested=changed.name==name,sha256=digest))
    require(any(x['name']==name for x in graph),'Fixed initial target not marked for installation.')
    return sorted(graph,key=lambda row:row['name'])


def legacy_initial(name):
    """Existing named/acknowledged flow, restricted to fully fresh signed changes under real APT locks."""
    require(os.geteuid()==0,'Fixed initial install requires root worker.')
    require(name in LEGACY_INITIAL,'Package not in fixed initial-install list.')
    apt,apt_pkg=apt_setup()
    with apt_pkg.FileLock('/var/lib/apt/lists/lock'), apt_pkg.SystemLock():
        before=config_fingerprint();clean_dpkg()
        cache=apt.Cache(memonly=True);held=held_names()
        graph=resolve_legacy_initial(cache,apt_pkg,name,held)
        require(before==config_fingerprint(),'Local package metadata changed; retry after local inspection.')
        print(json.dumps({'event':'fixed-initial-install-verified','target':name,'graph':graph},sort_keys=True),flush=True)
        require(cache.commit(allow_unauthenticated=False),'Fixed initial install did not complete; inspect local dpkg state.')
    clean_dpkg()
    result=verify_versions(graph)
    require(all(x['verification']=='matched' for x in result),'Fixed initial package result not fully verified.')
    print(json.dumps({'event':'fixed-initial-install-complete','target':name,'count':len(graph)},sort_keys=True),flush=True)


def main():
    if len(sys.argv)==3 and sys.argv[1]=='--legacy-initial':
        try:legacy_initial(sys.argv[2])
        except PlanRejected as e:
            print(str(e),file=sys.stderr,flush=True);raise SystemExit(1)
        except Exception:
            print('Fixed signed initial installation failed or package state is unavailable; inspect local APT/dpkg before retrying.',file=sys.stderr,flush=True)
            raise SystemExit(1)
        return
    if len(sys.argv)!=2 or sys.argv[1]!='--query':raise SystemExit(2)
    try:
        raw=sys.stdin.buffer.read(16385)
        require(len(raw)<=16384,'Oversized package query.')
        data=query(json.loads(raw))
        encoded=json.dumps({'ok':True,'data':data},separators=(',',':')).encode()
        require(len(encoded)<=MAX_OUTPUT,'Package response too large; narrow query.')
        print(encoded.decode())
    except PlanRejected as e:
        print(json.dumps({'ok':False,'error':str(e)}))
    except Exception:
        print(json.dumps({'ok':False,'error':'Local APT package metadata unavailable or busy; inspect local state before retrying.'}))


if __name__=='__main__':main()
