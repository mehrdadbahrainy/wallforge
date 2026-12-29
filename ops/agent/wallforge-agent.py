#!/usr/bin/python3
"""Bounded local UFW Safe Apply agent for native Ubuntu or host-attested isolated labs."""
import argparse
import base64
import contextlib
import configparser
import fcntl
import grp
import hashlib
import ipaddress
import importlib.util
import json
import os
import pathlib
import pwd
import re
import secrets
import shlex
import unicodedata
import selectors
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time

MAX_MESSAGE = 16384
MAX_RULES = 256
MAX_DISABLED_FILE = 256 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_AUDIT_BYTES = 4 * 1024 * 1024
PREVIEW_SECONDS = 120
ROLLBACK_SECONDS = 90
FILES = ('user.rules', 'user6.rules')
STATE = pathlib.Path('/var/lib/wallforge-agent')
APT_HELPER = pathlib.Path(__file__).with_name('wallforge-apt-transactions.py')
PACKAGE_PLAN_SECONDS = 120
PACKAGE_PLAN_ACTORS = 16
PACKAGE_JOB_LIMIT = 48
PACKAGE_JOB_MAX = 512 * 1024
PACKAGE_ID = re.compile(r'[0-9a-f]{48}\Z')
SOCKET = pathlib.Path('/run/wallforge-agent/control.sock')
UFW = pathlib.Path('/etc/ufw')

class Rejected(Exception):
    pass


class LiveRouteUnverified(Rejected):
    """No safe proof that an unguarded live user-forward chain is empty."""


class AptPolicyFailed(Rejected):
    """Only the fixed read-only APT policy command may signal the known cache race."""
    def __init__(self, retryable=False):
        super().__init__('Local APT package metadata unavailable; inspect local system journal.')
        self.retryable = retryable


def require(condition, message):
    if not condition:
        raise Rejected(message)


def write_atomic(path, data, mode=0o600, gid=None):
    fd, temp = tempfile.mkstemp(prefix='.wf-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        if gid is not None:
            os.fchown(fd,0,gid)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Duplicate JSON key.')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(Rejected('Invalid JSON number.')))


def keys(data, expected):
    require(isinstance(data, dict) and set(data) == set(expected), 'Invalid request fields.')


def normalized_network(value, family):
    require(isinstance(value, str) and 1 <= len(value) <= 64, 'Invalid network.')
    require('%' not in value, 'Scoped IPv6 addresses are unsupported.')
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise Rejected('Invalid IP or CIDR.') from exc
    require(net.version == family, 'Network IP version mismatch.')
    return str(net)


# Qualified Ubuntu UFW native CLI protocol vocabulary. Never infer arbitrary IP
# protocol numbers, ICMP framework rules or multiport by passing user text.
PORT_PROTOCOLS=('tcp','udp','any')
PORTLESS_PROTOCOLS=('ipv6','esp','ah','igmp','gre','vrrp')
IPV4_ONLY_PROTOCOLS=('ipv6','igmp')
QUALIFIED_UFW_VERSION='0.36.2-6'  # Noble and fallback display for unknown versions.
JAMMY_UFW_VERSION='0.36.1-4ubuntu0.1'
# Exact signed Ubuntu package versions; no prefix matching or version ranges.
# Jammy's shipped compiler/parser has no VRRP vocabulary. All other managed
# paths still require the same runtime, projection, profile and reload guards.
UFW_QUALIFIED_PROTOCOLS={
    QUALIFIED_UFW_VERSION:PORT_PROTOCOLS+PORTLESS_PROTOCOLS,
    JAMMY_UFW_VERSION:PORT_PROTOCOLS+tuple(p for p in PORTLESS_PROTOCOLS if p!='vrrp'),
}


def qualified_ufw_version(version):
    return version in UFW_QUALIFIED_PROTOCOLS


def qualified_ufw_protocol(version,protocol):
    return protocol in UFW_QUALIFIED_PROTOCOLS.get(version,())


def qualified_ufw_display(version):
    return version if qualified_ufw_version(version) else QUALIFIED_UFW_VERSION


def normalized_ports(value):
    """Bounded numeric selectors; canonical sorted disjoint ranges."""
    require(isinstance(value,list) and len(value)<=15,'Invalid port selector list.')
    result=[];units=0
    for interval in value:
        require(isinstance(interval,list) and len(interval)==2 and all(type(n) is int for n in interval)
                and 1<=interval[0]<=interval[1]<=65535,'Invalid port selector interval.')
        units+=1 if interval[0]==interval[1] else 2
        result.append(list(interval))
    require(units<=15,'UFW accepts at most 15 multiport units per selector.')
    result.sort()
    require(all(a[1]<b[0] for a,b in zip(result,result[1:])),'Port selector intervals overlap.')
    return result


def selector_ports(rule,side):
    if 'sourcePorts' in rule:return rule[side+'Ports']
    return [[rule['portStart'],rule['portEnd']]] if side=='destination' and rule['portStart'] is not None else []


def selector_text(ports):
    return ','.join(str(a) if a==b else f'{a}:{b}' for a,b in ports) or 'any'


def rule_direction(rule):
    return rule.get('direction','in')


def rule_interface(rule):
    return rule.get('interface')


def route_rule(rule):
    return rule is not None and rule_direction(rule)=='route'


def rule_link_names(rule):
    if rule is None:return ()
    if route_rule(rule):return (rule['inputInterface'],rule['outputInterface'])
    return (rule_interface(rule),) if rule_interface(rule) is not None else ()


def scoped_rule(rule):
    return rule is not None and (rule_direction(rule)!='in' or rule_interface(rule) is not None)


def valid_interface(value):
    return isinstance(value,str) and value!='lo' and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',value) is not None


def affects_protected(rule,protected):
    # Outbound packets may be management replies (local source port) or
    # management requests (remote destination port). Never infer a safe
    # management client network or depend on conntrack/default policy.
    if rule_direction(rule) in ('out','route'):
        if rule['protocol'] not in ('tcp','udp'):return bool(protected)
        for side in ('source','destination'):
            ports=selector_ports(rule,side)
            if not ports or any(a<=port<=b for a,b in ports for port in protected):return bool(protected)
        return False
    if rule['protocol'] in PORTLESS_PROTOCOLS:return False
    dest=selector_ports(rule,'destination')
    if not dest:return bool(protected)
    return any(a<=port<=b for a,b in dest for port in protected)


def port_display(rule,side='destination'):
    if rule is None or rule['protocol'] in PORTLESS_PROTOCOLS:return None
    return selector_text(selector_ports(rule,side))


ANNOTATION_MODES=('none','log','log-all')
COMMENT_MAX_BYTES=96
COMMENT_RESERVED=frozenset(('in','out','log','log-all','comment','delete','insert','prepend','route','allow','deny','reject','limit','from','to','port','proto','on','app','any'))

def annotated_rule(rule):
    return rule is not None and ('logMode' in rule or 'comment' in rule)

def normalized_comment(value):
    if value is None:return None
    require(type(value) is str and value and value==value.strip(' ') and
            unicodedata.normalize('NFC',value)==value and
            all(unicodedata.category(c)[0] in ('L','N') or c in ' .,_-:()' for c in value) and
            value.casefold() not in COMMENT_RESERVED and len(value.encode('utf-8'))<=COMMENT_MAX_BYTES,
            'Comment must be bounded plain text without reserved UFW keywords or unsupported characters.')
    return value

PROFILE_RULE_FIELDS=('applicationProfile','profileDefinitionSha256','profileSourceSha256')

def profile_rule(rule):
    return rule is not None and 'applicationProfile' in rule

def expanded_rule(rule):
    return rule is not None and (annotated_rule(rule) or profile_rule(rule) or scoped_rule(rule) or 'sourcePorts' in rule or rule['protocol'] not in ('tcp','udp') or rule['portStart'] is None)


# Exact active assignments shipped in qualified Ubuntu UFW 0.36.2-6
# /etc/ufw/sysctl.conf. UFW reload reapplies that file, not just forwarding
# keys; custom values (e.g. disable_ipv6/rp_filter) could change topology or
# reachability without a WallForge preview. Require the complete stock set.
STOCK_ROUTE_SYSCTLS={
    'net/ipv4/conf/all/accept_redirects':'0',
    'net/ipv4/conf/default/accept_redirects':'0',
    'net/ipv6/conf/all/accept_redirects':'0',
    'net/ipv6/conf/default/accept_redirects':'0',
    'net/ipv4/icmp_echo_ignore_broadcasts':'1',
    'net/ipv4/icmp_ignore_bogus_error_responses':'1',
    'net/ipv4/icmp_echo_ignore_all':'0',
    'net/ipv4/conf/all/log_martians':'0',
    'net/ipv4/conf/default/log_martians':'0',
}


# The first routed phase only qualifies the stock, active dual-stack
# reload configuration. Alternate defaults/IPv6/logging need their own
# preview and recovery contract in the later global-policy phase.
STOCK_ROUTE_DEFAULTS={
    'IPV6':'yes','DEFAULT_INPUT_POLICY':'DROP','DEFAULT_OUTPUT_POLICY':'ACCEPT',
    'DEFAULT_FORWARD_POLICY':'DROP','DEFAULT_APPLICATION_POLICY':'SKIP',
    'MANAGE_BUILTINS':'no','IPT_SYSCTL':'/etc/ufw/sysctl.conf','IPT_MODULES':'',
}
STOCK_ROUTE_CONF={'ENABLED':'yes','LOGLEVEL':'low'}


def stock_shell_assignments(text,expected):
    require('\x00' not in text,'Unrecognized UFW reload configuration.')
    values={}
    for line in text.split('\n'):
        if not line.strip(' \t\r') or line.lstrip(' \t').startswith('#'):continue
        # These files are sourced as shell configuration by ufw-init.
        # Do not reinterpret whitespace-around-equals or arbitrary shell syntax.
        match=re.fullmatch(r"""([A-Z0-9_]+)=(?:"([A-Za-z0-9_./-]*)"|'([A-Za-z0-9_./-]*)'|([A-Za-z0-9_./-]+))""",line)
        require(match is not None and match[1] in expected and match[1] not in values,
                'Unrecognized UFW reload configuration syntax.')
        values[match[1]]=next(v for v in match.groups()[1:] if v is not None)
    require(values==expected,'Non-stock or incomplete UFW reload configuration. Use local console.')


def route_reload_policy(default_text,sysctl_text,ufw_conf_text):
    """Only stock active dual-stack configuration and exact active sysctl assignments."""
    stock_shell_assignments(default_text,STOCK_ROUTE_DEFAULTS)
    stock_shell_assignments(ufw_conf_text,STOCK_ROUTE_CONF)
    settings={}
    require('\x00' not in sysctl_text,'Unrecognized UFW reload sysctl policy.')
    for line in sysctl_text.split('\n'):
        # procps sysctl -p (4.0.4) skips only whole-line #/; comments.
        # It does NOT strip inline trailing comments from values. Recognize
        # only exact stock numeric assignments, with ordinary whitespace and
        # all-dot or all-slash equivalent keys (never mixed separator forms).
        stripped=line.strip(' \t\r')
        if not stripped or stripped.startswith(('#',';')):continue
        match=re.fullmatch(r'([a-z0-9_./]+)[ \t]*=[ \t]*([01])',stripped)
        require(match is not None and not ('.' in match[1] and '/' in match[1]),
                'Unrecognized UFW reload sysctl policy.')
        key=match[1].replace('.','/')
        require(key in STOCK_ROUTE_SYSCTLS and key not in settings and match[2]==STOCK_ROUTE_SYSCTLS[key],
                'Non-stock UFW reload sysctl policy; routed changes require the exact stock active settings.')
        settings[key]=match[2]
    require(settings==STOCK_ROUTE_SYSCTLS,'Incomplete stock UFW reload sysctl policy.')
    return dict(digest=hashlib.sha256(json.dumps([default_text,sysctl_text,ufw_conf_text],separators=(',',':')).encode()).hexdigest(),
                ipv6=True,configuredDefaultPolicy='drop')


def rule_capabilities(version,interfaces=None,forwarding=None,reload_policy=None,eligible=None,live_qualified=False):
    enabled=qualified_ufw_version(version)
    forwarding=forwarding or {};eligible=eligible or {}
    def family_ready(f):return enabled and reload_policy is not None and live_qualified and forwarding.get(f) is True and len(eligible.get(f,{}))>=2
    route_available=any(family_ready(f) for f in (4,6))
    def forwarding_status(f):
        return 'enabled' if forwarding.get(f) is True else 'disabled' if forwarding.get(f) is False else 'unavailable'
    return dict(qualifiedUfwVersion=qualified_ufw_display(version),observedUfwVersion=version,
        expandedAvailable=enabled,directionSelectors=dict(available=enabled,directions=['in','out'],outboundRequiresBothPorts=True,routeAvailable=route_available,interfaceAvailable=enabled and interfaces is not None,interfaces=[dict(name=n,index=i) for n,i in sorted((interfaces or {}).items())]),routeSelectors=dict(available=route_available,protocols=['tcp','udp'],requiresDistinctInterfaces=True,requiresBothPorts=True,requiresExplicitNetworks=True,forwardingReadOnly=True,reloadPolicyQualified=reload_policy is not None,liveReloadQualified=live_qualified,reloadPolicyDigest=reload_policy['digest'] if reload_policy else None,configuredDefaultPolicy=reload_policy['configuredDefaultPolicy'] if reload_policy else None,families=[dict(family=f,forwarding=forwarding_status(f),available=family_ready(f),eligibleInterfaces=[dict(name=n,index=i) for n,i in sorted(eligible.get(f,{}).items())]) for f in (4,6)]),portSelectors=dict(available=enabled,protocols=['tcp','udp'],maxUnitsPerSelector=15,rangeUnits=2,sourceOptional=True,destinationRequired=True,numericOnly=True),actions=['allow','deny','reject'],direction='in',
        protocols=[dict(protocol=proto,families=[4,6],selector='destination-single-or-range',available=True)
                   for proto in ('tcp','udp')]+
                  [dict(protocol='any',families=[4,6],selector='destination-single-tcp-udp',available=enabled)]+
                  [dict(protocol=proto,families=[4] if proto in IPV4_ONLY_PROTOCOLS else [4,6],
                        selector='portless',available=qualified_ufw_protocol(version,proto)) for proto in PORTLESS_PROTOCOLS],
        broadPortlessProtected=['any','tcp','udp'],
        warning='Any with a single destination port matches TCP and UDP. Ranges require explicit TCP/UDP. IPv6 encapsulation is IP protocol 41, not the address family. ICMP is not a native CLI protocol.')

# A1: bounded read-only catalogue of installed UFW application definitions.
# This is intentionally not an application-rule editor or an app-update wrapper.
PROFILE_MAX_FILES=128
PROFILE_MAX_DIRECTORY_ENTRIES=256
PROFILE_MAX_FILE=16384
PROFILE_MAX_TOTAL=262144
PROFILE_MAX_RECORDS=128
PROFILE_MAX_COMPONENTS=16
PROFILE_NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9 _.+\-]{0,63}\Z')
PROFILE_FILENAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.+\-]{0,127}\Z')
PROFILE_BACKUPS=('.dpkg-new','.dpkg-old','.dpkg-dist','.rpmnew','.rpmsave','~')
PROFILE_RESERVED=frozenset(('all','any','allow','deny','reject','limit','in','out','route','proto','from','to','app','port','on','log','log-all','comment','delete','insert','prepend','default','info','list','update'))


def trusted_profile_directory(parts):
    """Fixed path components supplied only by product code. Never follow a
    symlink or use an untrusted/writable directory for privileged reads."""
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open('/',flags)
    try:
        for component in parts:
            info=os.fstat(fd)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,
                    'Untrusted application profile directory.')
            child=os.open(component,flags,dir_fd=fd)
            os.close(fd);fd=child
        info=os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,
                'Untrusted application profile directory.')
        return fd
    except BaseException:
        os.close(fd)
        raise


def profile_stat_signature(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def read_trusted_profile_file(fd,name,limit):
    """Descriptor-relative bounded regular files only. O_NONBLOCK prevents
    hanging on a raced FIFO before fstat; no follow and no host data writes."""
    before=os.stat(name,dir_fd=fd,follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_uid==0 and not before.st_mode&0o022 and
            before.st_nlink==1 and 0<=before.st_size<=limit,'Untrusted or oversized application profile file.')
    file_fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        observed=os.fstat(file_fd)
        require(profile_stat_signature(observed)==profile_stat_signature(before),'Application profile file changed while opening.')
        with os.fdopen(file_fd,'rb',closefd=False) as handle:raw=handle.read(limit+1)
        require(len(raw)<=limit and len(raw)==observed.st_size and
                profile_stat_signature(os.fstat(file_fd))==profile_stat_signature(observed) and
                profile_stat_signature(os.stat(name,dir_fd=fd,follow_symlinks=False))==profile_stat_signature(observed),
                'Application profile file changed during read.')
        return raw
    finally:os.close(file_fd)


# D1 is a read-only, narrow status summary. Never call UFW show raw-style
# reports: 0.36.2-6 initcaps creates/appends/flushes/deletes test chains.
D1_CONFIG_LIMIT=16384
D1_VERSION_ARGV=('/usr/bin/dpkg-query','-W','-f=${Version}','ufw')
D1_STATUS_ARGV=('/usr/sbin/ufw','status','numbered')
D1_DEFAULT_VALUES={
    'IPV6':{'yes','no'},'DEFAULT_INPUT_POLICY':{'ACCEPT','DROP','REJECT'},
    'DEFAULT_OUTPUT_POLICY':{'ACCEPT','DROP','REJECT'},'DEFAULT_FORWARD_POLICY':{'ACCEPT','DROP','REJECT'},
    'DEFAULT_APPLICATION_POLICY':{'ACCEPT','DROP','REJECT','SKIP'},'MANAGE_BUILTINS':{'yes','no'},
    'IPT_SYSCTL':{'/etc/ufw/sysctl.conf'},'IPT_MODULES':{''},
}
D1_CONF_VALUES={'ENABLED':{'yes','no'},'LOGLEVEL':{'off','low','medium','high','full'}}


def d1_assignments(raw,allowed):
    require(len(raw)<=D1_CONFIG_LIMIT,'UFW status details configuration unavailable.')
    text=raw.decode('utf-8','strict')
    require(all(c.isprintable() or c in '\n\t' for c in text),'UFW status details configuration unavailable.')
    values={}
    for line in text.split('\n'):
        if not line.strip(' \t') or line.lstrip(' \t').startswith('#'):continue
        # Accept only exact unquoted or double-quoted simple assignments, no
        # shell evaluation, whitespace-around-equals, inline comments, duplicate
        # or unknown keys. Single-quoted values are not interpreted by vendor
        # get_defaults regexp. Unknown custom module/sysctl configuration fails closed.
        match=re.fullmatch(r'([A-Z0-9_]+)=(?:"([A-Za-z0-9_./-]*)"|([A-Za-z0-9_./-]+))',line)
        require(match is not None and match[1] in allowed and match[1] not in values,
                'UFW status details configuration unavailable.')
        value=match[2] if match[2] is not None else match[3]
        require(value in allowed[match[1]],'UFW status details configuration unavailable.')
        values[match[1]]=value
    require(values.keys()==allowed.keys(),'UFW status details configuration unavailable.')
    return values


def d1_read_config():
    result=[]
    for parts,name in ((('etc','default'),'ufw'),(('etc','ufw'),'ufw.conf')):
        fd=trusted_profile_directory(parts)
        try:result.append(read_trusted_profile_file(fd,name,D1_CONFIG_LIMIT))
        finally:os.close(fd)
    return tuple(result)


def d1_capture(argv):
    # Fixed allowlist only; collect pipe bytes under a real cap rather than
    # subprocess.run(...,PIPE) followed by a length check. Never expose stderr.
    require(argv in (D1_VERSION_ARGV,D1_STATUS_ARGV),'Unsupported UFW status details operation.')
    limit,seconds=(128,2) if argv==D1_VERSION_ARGV else (262144,5)
    return _d1_capture_process(argv,limit,seconds)


def _d1_capture_process(argv,limit,seconds):
    end=time.monotonic()+seconds
    with subprocess.Popen(argv,env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True) as proc:
        output=bytearray();errors=0;reaped=False
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout,selectors.EVENT_READ,True)
                selector.register(proc.stderr,selectors.EVENT_READ,False)
                while selector.get_map():
                    remaining=end-time.monotonic()
                    require(remaining>0,'UFW status details observation unavailable.')
                    ready=selector.select(remaining)
                    require(ready,'UFW status details observation unavailable.')
                    for key,_ in ready:
                        if key.data:remaining_bytes=limit-len(output)
                        else:remaining_bytes=1024-errors
                        chunk=os.read(key.fd,min(8192,remaining_bytes+1))
                        if not chunk:selector.unregister(key.fileobj);continue
                        require(len(chunk)<=remaining_bytes,'UFW status details observation unavailable.')
                        if key.data:output.extend(chunk)
                        else:errors+=len(chunk)
            # Peek at exit without reaping the private group leader. Keep its
            # PID reserved until pipe, exit, stderr and UTF-8 validation succeeds;
            # otherwise a rejected observation must also kill silent descendants
            # whose stdio was redirected, without risking a recycled PGID.
            while True:
                remaining=end-time.monotonic()
                require(remaining>0,'UFW status details observation unavailable.')
                try:exited=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                except ChildProcessError:
                    reaped=True  # No longer own a waitable leader; never signal a potentially reused group.
                    raise Rejected('UFW status details observation unavailable.')
                if exited is not None:break
                time.sleep(min(.01,remaining))
            require(exited.si_code==os.CLD_EXITED and exited.si_status==0 and errors==0,
                    'UFW status details observation unavailable.')
            decoded=bytes(output).decode('utf-8','strict')
            # The kernel reported an already-exited leader; reap only after validation.
            proc.wait();reaped=True
            return decoded
        except BaseException:
            # Leader remains unreaped even if it exited; PID cannot be recycled.
            # Kill only this private group (including silent descendants).
            if not reaped:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            raise


def d1_status_details(observe=True):
    result=dict(readOnly=True,manageable=False,observedUfwVersion=None,configuration=None,
                configurationStatus='unavailable',observedManagedStatus='unknown',agreement='unknown',
                effectivePolicy='not-inspected',observationSource='ufw-status-numbered-chain-presence',issues=[])
    try:
        version=d1_capture(D1_VERSION_ARGV).strip()
        if not qualified_ufw_version(version):
            result['issues']=['unqualified-ufw-version'];return result
        result['observedUfwVersion']=version
    except (OSError,Rejected,UnicodeError,subprocess.TimeoutExpired):
        result['issues']=['ufw-version-unavailable'];return result
    try:
        before=d1_read_config()
        defaults=d1_assignments(before[0],D1_DEFAULT_VALUES)
        conf=d1_assignments(before[1],D1_CONF_VALUES)
    except (OSError,Rejected,UnicodeError):
        result['issues']=['configuration-unavailable'];return result
    if observe:
        try:
            status=d1_capture(D1_STATUS_ARGV)
            lines=status.split('\n')
            headers=[line for line in lines if line.startswith('Status:')]
            require(headers in (['Status: active'],['Status: inactive']) and lines[0]==headers[0],
                    'UFW status details observation unavailable.')
            if headers==['Status: inactive']:
                require(all(not line for line in lines[1:]),'UFW status details observation unavailable.')
            result['observedManagedStatus']=headers[0][8:]
        except (OSError,Rejected,UnicodeError,subprocess.TimeoutExpired):
            result['issues'].append('managed-status-unavailable')
    else:
        # Do not contend for UFW's runtime lock while a pending change relies on
        # the independent rollback timer. Configured values remain useful.
        result['issues'].append('pending-change-observation-deferred')
    try:
        # Do not publish a mixed-version or mixed-configuration observation.
        require(d1_capture(D1_VERSION_ARGV).strip()==version and d1_read_config()==before,
                'UFW status details changed during read.')
    except (OSError,Rejected,UnicodeError,subprocess.TimeoutExpired):
        result.update(observedUfwVersion=None,observedManagedStatus='unknown',issues=['configuration-or-version-changed']);return result
    policies={'ACCEPT':'allow','DROP':'deny','REJECT':'reject','SKIP':'skip'}
    result['configuration']=dict(enabled=conf['ENABLED']=='yes',ipv6=defaults['IPV6']=='yes',
        logging=conf['LOGLEVEL'],incoming=policies[defaults['DEFAULT_INPUT_POLICY']],
        outgoing=policies[defaults['DEFAULT_OUTPUT_POLICY']],routed=policies[defaults['DEFAULT_FORWARD_POLICY']],
        application=policies[defaults['DEFAULT_APPLICATION_POLICY']],manageBuiltins=defaults['MANAGE_BUILTINS']=='yes')
    result['configurationStatus']='known'
    if result['observedManagedStatus']!='unknown':
        result['agreement']='matches' if (result['observedManagedStatus']=='active')==result['configuration']['enabled'] else 'mismatch'
    return result


# P5A0: static stock framework provenance only, never a live/effective
# kernel projection or a framework mutation. Ubuntu Noble ufw 0.36.2-6
# archive package sha256 096eb403ecaf6740d160bb306970f025222ef71324319cc1cb78d06dfa462ef1.
# Ubuntu Jammy UFW 0.36.1-4ubuntu0.1 archive package sha256
# 24d8307789d20fe5220f1fccbefa37a6f3d72403229dead6a5d9e71a8e828ad4.
# Both signed package indexes and extracted hashes independently match every
# pinned stock registry file byte-for-byte; runtime qualification remains exact.
P5A_FILE_LIMIT=16384
P5A_TOTAL_LIMIT=131072  # Aggregate reserved read bytes across BOTH observations.
P5A_ROW_LIMIT=128
P5A_RESPONSE_LIMIT=32768
P5A_VERSION_ARGV=('/usr/bin/dpkg-query','-W',r'-f=${Status}\n${Version}\n${Architecture}\n','ufw')
P5A_VERSION_OUTPUT='install ok installed\n0.36.2-6\nall\n'
P5A_VERSION_OUTPUTS={P5A_VERSION_OUTPUT:QUALIFIED_UFW_VERSION,
    'install ok installed\n0.36.1-4ubuntu0.1\nall\n':JAMMY_UFW_VERSION}
P5A_SLOTS=(
    ('before-v4','ipv4','before','before.rules','d63bc8bb2df0d20909267b7b40cb5cc187baba6e0baf95bbf71ac14f92df8e6c',(
        ('input',('loopback','established-related','invalid-log','invalid-drop','icmp-destination-unreachable','icmp-time-exceeded','icmp-parameter-problem','icmp-echo-request-fallback','dhcp-client','nonlocal-guard','multicast-mdns','multicast-upnp')),
        ('output',('loopback','established-related')),
        ('forward',('established-related','icmp-destination-unreachable','icmp-time-exceeded','icmp-parameter-problem','icmp-echo-request-fallback')),
        ('not-local',('local-return','multicast-return','broadcast-return','nonlocal-log','nonlocal-drop')))),
    ('before-v6','ipv6','before','before6.rules','e31099b46c2ae40afa92e90dbe5d575c438327e1a4374355872f5eb37db3307b',(
        ('input',('loopback','rh0-drop','established-related','icmpv6-echo-reply','invalid-log','invalid-drop','icmpv6-destination-unreachable','icmpv6-packet-too-big','icmpv6-time-exceeded','icmpv6-parameter-problem','icmpv6-echo-request-fallback','router-solicitation','router-advertisement','neighbor-solicitation','neighbor-advertisement','ind-solicitation','ind-advertisement','mld-query','mld-report','mld-done','mld-report-v2','send-certificate-solicitation','send-certificate-advertisement','mr-advertisement','mr-solicitation','mr-termination','home-agent-discovery-request','home-agent-discovery-reply','mobile-prefix-solicitation','mobile-prefix-advertisement','dhcpv6-client','multicast-mdns','multicast-upnp')),
        ('output',('loopback','rh0-drop','established-related','icmpv6-destination-unreachable','icmpv6-packet-too-big','icmpv6-time-exceeded','icmpv6-parameter-problem','icmpv6-echo-request-fallback','icmpv6-echo-reply','router-solicitation','neighbor-advertisement','neighbor-solicitation','router-advertisement','ind-solicitation','ind-advertisement','mld-query','mld-report','mld-done','mld-report-v2','send-certificate-solicitation','send-certificate-advertisement','mr-advertisement','mr-solicitation','mr-termination')),
        ('forward',('rh0-drop','established-related','icmpv6-destination-unreachable','icmpv6-packet-too-big','icmpv6-time-exceeded','icmpv6-parameter-problem','icmpv6-echo-request-fallback','icmpv6-echo-reply')))),
    ('after-v4','ipv4','after','after.rules','c1be61c17e850ea16dc5a02be22e0ec79b631904c2383353da360bce2dfc6b64',(
        ('input',('policy-skip-netbios-name','policy-skip-netbios-datagram','policy-skip-netbios-session','policy-skip-smb','policy-skip-dhcp-server','policy-skip-dhcp-client','policy-skip-broadcast')),)),
    ('after-v6','ipv6','after','after6.rules','ee5f2e14d2ae6c33ffac9614dfc6035f33a1faae94542751738f26b2859e3e13',(
        ('input',('policy-skip-netbios-name','policy-skip-netbios-datagram','policy-skip-netbios-session','policy-skip-smb','policy-skip-dhcpv6-client','policy-skip-dhcpv6-server')),)),
)
P5A_DIRECTORIES=(('etc','ufw'),('usr','share','ufw','iptables'))


def p5a_version():
    # No caller-supplied argv. Confirm installed package state, not just a
    # residual dpkg version; use the existing bounded pipe collector only.
    return P5A_VERSION_OUTPUTS.get(_d1_capture_process(P5A_VERSION_ARGV,128,2),False)


def p5a_read_file(fd,name,info):
    # The per-file reservation includes exactly one oversize detection byte.
    # Do not reuse the buffered A1 reader: its read-ahead can exceed this
    # reservation if the file grows after descriptor validation.
    signature=profile_stat_signature(info)
    file_fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        require(profile_stat_signature(os.fstat(file_fd))==signature,'Framework file changed while opening.')
        remaining=info.st_size+1
        raw=bytearray()
        while remaining:
            chunk=os.read(file_fd,remaining)
            if not chunk:break
            raw.extend(chunk)
            remaining-=len(chunk)
        require(len(raw)==info.st_size and
                profile_stat_signature(os.fstat(file_fd))==signature and
                profile_stat_signature(os.stat(name,dir_fd=fd,follow_symlinks=False))==signature,
                'Framework file changed during read.')
        return raw
    finally:os.close(file_fd)


def p5a_file(fd,name,budget):
    try:
        info=os.stat(name,dir_fd=fd,follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022 and
                info.st_nlink==1 and 0<=info.st_size<=P5A_FILE_LIMIT,'Framework file unavailable.')
        # Reserve possible actual read bytes BEFORE opening, including a raced
        # file or one extra byte used to detect oversize. Never reclaim budget.
        require(info.st_size+1<=budget[0],'Framework aggregate read limit.')
        budget[0]-=info.st_size+1
        sig=profile_stat_signature(info)
        raw=p5a_read_file(fd,name,info)
        require(profile_stat_signature(os.stat(name,dir_fd=fd,follow_symlinks=False))==sig,
                'Framework file changed during observation.')
        # Never parse the raw bytes, even if they look like a curated template.
        return (sig,hashlib.sha256(raw).hexdigest())
    except (OSError,Rejected,UnicodeError):return None


def p5a_observation(budget):
    """One complete version + eight fixed-file observation; no raw data leaves
    the helper. Capture directory/file identity, metadata excluding atime and
    internal digests. Both observations are required before producing rows."""
    try:version=p5a_version()
    except (OSError,Rejected,UnicodeError,subprocess.TimeoutExpired):version=None
    dirs=[]
    for path in P5A_DIRECTORIES:
        fd=None
        try:
            fd=trusted_profile_directory(path)
            before=profile_stat_signature(os.fstat(fd))
            files=tuple(p5a_file(fd,slot[3],budget) for slot in P5A_SLOTS)
            after=profile_stat_signature(os.fstat(fd))
            dirs.append((before,files) if before==after else (None,(None,)*len(P5A_SLOTS)))
        except (OSError,Rejected,UnicodeError):dirs.append((None,(None,)*len(P5A_SLOTS)))
        finally:
            if fd is not None:os.close(fd)
    return version,tuple(dirs)


def p5a_framework_inventory(scope):
    require(scope in ('native-host','isolated-container'),'Framework scope unavailable.')
    result=dict(readOnly=True,manageable=False,scope=scope,observedUfwVersion=None,
                available=False,effectiveState='not-inspected',
                capabilities=dict(frameworkWrite=False,icmpWrite=False,sctpWrite=False),
                files=[dict(slot=s[0],family=s[1],stage=s[2],status='unavailable',rows=[]) for s in P5A_SLOTS],issues=[])
    budget=[P5A_TOTAL_LIMIT]
    first=p5a_observation(budget);second=p5a_observation(budget)
    if first!=second:
        result['issues']=['framework-observation-unstable'];return result
    version,dirs=first
    if version not in P5A_VERSION_OUTPUTS.values():
        result['issues']=['ufw-version-unavailable' if version is None else 'unqualified-ufw-version'];return result
    result['observedUfwVersion']=version
    all_stock=True
    for i,slot in enumerate(P5A_SLOTS):
        pair=[d[1][i] for d in dirs]
        if any(record is None for record in pair):all_stock=False;continue
        status='verified-stock' if all(record[1]==slot[4] for record in pair) else 'external-unparsed'
        result['files'][i]['status']=status
        if status!='verified-stock':all_stock=False
    # No partial stock rows when the whole two-observation generation is
    # unavailable or external. Stable file-level statuses are still useful.
    if not all_stock:
        result['issues']=['framework-generation-unqualified'];return result
    row_count=sum(len(purposes) for slot in P5A_SLOTS for _,purposes in slot[5])
    require(row_count<=P5A_ROW_LIMIT,'Framework registry limit exceeded.')
    for i,s in enumerate(P5A_SLOTS):
        result['files'][i]['rows']=[dict(stockId=f'{s[0]}:{chain}:{ordinal}',chain=chain,ordinal=ordinal,
            purpose=purpose,provenance='stock-package',immutable=True,manageable=False,
            ufwNumber=None,effectiveState='not-inspected')
            for chain,purposes in s[5] for ordinal,purpose in enumerate(purposes,1)]
    result['available']=True
    # Bound actual on-wire envelope including newline; fail closed rather than
    # return a truncated or partially verified result. All IDs/enums are fixed.
    require(len(json.dumps({'ok':True,'data':result},separators=(',',':')).encode())+1<P5A_RESPONSE_LIMIT,
            'Framework response limit exceeded.')
    return result


def profile_directory_snapshot():
    fd=trusted_profile_directory(('etc','ufw','applications.d'))
    try:
        before=profile_stat_signature(os.fstat(fd))
        names=[]
        with os.scandir(fd) as entries:
            for entry in entries:
                require(len(names)<PROFILE_MAX_DIRECTORY_ENTRIES,'Too many application profile directory entries.')
                names.append(entry.name)
        files={};issues=[];attempted=0;total=0
        for name in sorted(names):
            # Match the vendor skip list before reading content.
            if name.startswith('.') or name.endswith(PROFILE_BACKUPS):continue
            if not PROFILE_FILENAME.fullmatch(name):
                issues.append('unsupported-filename');continue
            if attempted>=PROFILE_MAX_FILES:
                issues.append('catalogue-size-limit');break
            attempted+=1
            try:
                observed=os.stat(name,dir_fd=fd,follow_symlinks=False)
                require(0<=observed.st_size<=PROFILE_MAX_FILE,'Oversized application profile file.')
                # Reserve the maximum possible actual bytes even if a raced
                # or malformed file later fails its post-read checks.
                budget=observed.st_size+1
                if total+budget>PROFILE_MAX_TOTAL:
                    issues.append('catalogue-size-limit');break
                total+=budget
                raw=read_trusted_profile_file(fd,name,observed.st_size)
                files[name]=raw
            except (Rejected,OSError,UnicodeError):
                issues.append('untrusted-or-unreadable-file')
        require(before==profile_stat_signature(os.fstat(fd)),'Application profile directory changed during read.')
        return files,sorted(set(issues))
    finally:os.close(fd)


def profile_service_names(raw):
    """Bounded local /etc/services grammar, including aliases on every valid
    protocol. Conservative casefold collision (may refuse more than vendor).
    Missing/malformed input never means absence of a named service."""
    text=raw.decode('utf-8','strict')
    require('\x00' not in text,'Malformed service name source.')
    names=set()
    for line in text.split('\n'):
        value=line.split('#',1)[0].strip(' \t\r')
        if not value:continue
        require(value.isascii() and all(c.isprintable() or c=='\t' for c in value),'Malformed service name source.')
        tokens=re.split(r'[ \t]+',value)
        require(len(tokens)>=2 and len(tokens)<=64 and
                re.fullmatch(r'[0-9]{1,5}/[A-Za-z0-9][A-Za-z0-9_\-]{0,15}',tokens[1]) is not None and
                0<=int(tokens[1].split('/')[0])<=65535,'Malformed service name source.')
        for name in tokens[:1]+tokens[2:]:
            require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+\-]{0,127}',name) is not None,
                    'Malformed service alias.')
            names.add(name.casefold())
            require(len(names)<=8192,'Service name source exceeds safe limit.')
    require(names,'Missing or empty service name source.')
    return frozenset(names)


def profile_services_snapshot():
    """Only trusted exact local files NSS is qualified. Never call NSS:
    db/remote/mixed lookup cannot be proved from /etc/services alone, and a
    concurrent nsswitch change must not trigger network resolution."""
    fd=trusted_profile_directory(('etc',))
    try:
        nss=read_trusted_profile_file(fd,'nsswitch.conf',16384)
        text=nss.decode('utf-8','strict')
        require('\x00' not in text,'Malformed service name configuration.')
        rows=[line.split('#',1)[0].split(':',1)[1].split() for line in text.splitlines() if re.match(r'^\s*services\s*:',line)]
        if rows!=[['files']]:return None,'service-nss-unqualified'
        raw=read_trusted_profile_file(fd,'services',262144)
        names=profile_service_names(raw)
        digest=hashlib.sha256(json.dumps([hashlib.sha256(nss).hexdigest(),hashlib.sha256(raw).hexdigest()],separators=(',',':')).encode()).hexdigest()
        return (names,digest),None
    finally:os.close(fd)


def observe_profile_services():
    try:return profile_services_snapshot()
    except (Rejected,OSError,UnicodeError,ValueError):return None,'service-source-unavailable'


def profile_text(value,limit):
    if not isinstance(value,str):return None
    if not value or len(value.encode('utf-8'))>limit:return None
    if any(unicodedata.category(c).startswith('C') and c not in ('\n','\t') for c in value):return None
    return ' '.join(value.split()) or None


def profile_numeric_expansion(declared,protected):
    """Report exact bounded numeric component semantics; unavailable means
    not eligible for future rule operations, never a partial expansion."""
    reasons=set();result=[]
    if not isinstance(declared,str) or not re.fullmatch(r'[A-Za-z0-9_.,:|/+\-]{1,256}',declared):
        return None,['unsupported-port-syntax']
    components=declared.split('|')
    if not components or len(components)>PROFILE_MAX_COMPONENTS:return None,['too-many-components']
    for component in components:
        parts=component.split('/')
        if len(parts)>2:return None,['unsupported-port-syntax']
        value=parts[0];proto=parts[1] if len(parts)==2 else None
        if value.casefold()=='any':return None,['broad-ports']
        if proto not in (None,'tcp','udp'):return None,['unsupported-protocol']
        if not re.fullmatch(r'[0-9]+(?::[0-9]+)?(?:,[0-9]+(?::[0-9]+)?)*',value):
            return None,['named-or-unsupported-port']
        if proto is None:
            if ':' in value or ',' in value:return None,['implicit-protocol-multiport']
            reasons.add('implicit-protocol')
        try:
            intervals=normalized_ports([[int(t.split(':')[0]),int(t.split(':')[-1])] for t in value.split(',')])
        except (Rejected,ValueError):return None,['invalid-or-overlapping-ports']
        if selector_text(intervals)!=value:
            # Numeric order/leading zeros differ from the qualified canonical
            # form; report the bounded expansion, but do not qualify it.
            reasons.add('noncanonical-ports')
        for protocol in (('tcp','udp') if proto is None else (proto,)):
            if any(previous['protocol']==protocol and any(a<=v and u<=b for a,b in intervals for u,v in previous['ports']) for previous in result):
                reasons.add('duplicate-or-overlapping-components')
            if any(lo<=p<=hi for lo,hi in intervals for p in protected):reasons.add('protected-port')
            result.append(dict(protocol=protocol,ports=intervals,implicitProtocol=proto is None))
    return result,sorted(reasons)


def parse_profile_catalogue(files,protected,service_names):
    """Strict qualified subset of vendor RawConfigParser semantics. Unknown
    syntax, default inheritance and duplicate names remain non-actionable."""
    rows=[];issues=[]
    for filename,raw in sorted(files.items()):
        digest=hashlib.sha256(raw).hexdigest()
        parser=configparser.RawConfigParser(strict=True)
        try:
            text=raw.decode('utf-8','strict')
            require('\x00' not in text,'Invalid profile file.')
            parser.read_string(text)
        except (Rejected,UnicodeError,configparser.Error):
            issues.append('malformed-file');continue
        inherited=bool(parser.defaults())
        for name in parser.sections():
            require(len(rows)<PROFILE_MAX_RECORDS,'Too many installed application profiles.')
            reasons=[]
            if not PROFILE_NAME.fullmatch(name) or name!=name.strip() or name.casefold() in PROFILE_RESERVED or name.isdigit():
                # Do not expose malformed/unbounded input as a name.
                issues.append('unverified-profile-name');continue
            fields=dict(parser.items(name))
            if inherited:reasons.append('inherited-defaults')
            if set(fields)!= {'title','description','ports'}:reasons.append('unsupported-profile-fields')
            title=profile_text(fields.get('title'),128);description=profile_text(fields.get('description'),512)
            if title is None or description is None:reasons.append('unverified-profile-text')
            declared=fields.get('ports')
            expansion,port_reasons=profile_numeric_expansion(declared,protected or set())
            reasons.extend(port_reasons)
            if service_names is None:reasons.append('service-lookup-unqualified')
            elif name.casefold() in service_names:reasons.append('named-service-collision')
            if protected is None:reasons.append('management-protection-unqualified')
            definition=hashlib.sha256(json.dumps([name,fields],sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
            rows.append(dict(name=name,title=title,description=description,
                             declaredPorts=declared if isinstance(declared,str) and re.fullmatch(r'[A-Za-z0-9_.,:|/+\-]{1,256}',declared) else None,
                             numericExpansion=expansion,sourceFile=filename,sourceSha256=digest,definitionSha256=definition,
                             reasons=sorted(set(reasons)),readOnly=True,manageable=False))
    groups={}
    for row in rows:groups.setdefault(row['name'].casefold(),[]).append(row)
    result=[]
    for group in groups.values():
        if len(group)>1:
            same={r['name'] for r in group}
            for row in group:
                row['reasons']=sorted(set(row['reasons']+['duplicate-profile-name' if len(same)==1 else 'ambiguous-profile-case']))
        result.extend(group)
    return sorted(result,key=lambda r:(r['name'].casefold(),r['name'],r['sourceFile'])),sorted(set(issues))


def profile_catalogue(backend):
    version=backend.rule_version()
    result=dict(readOnly=True,manageable=False,qualifiedUfwVersion=qualified_ufw_display(version),
                observedUfwVersion=version,available=False,catalogSha256=None,serviceSourceSha256=None,protectedPorts=[],items=[],issues=[])
    if not qualified_ufw_version(version):
        result['issues']=['unqualified-ufw-version'];return result
    try:files,issues=profile_directory_snapshot()
    except (Rejected,OSError,UnicodeError):
        result['issues']=['catalogue-unavailable'];return result
    service_snapshot,service_issue=observe_profile_services()
    service_names=service_snapshot[0] if service_snapshot is not None else None
    result['serviceSourceSha256']=service_snapshot[1] if service_snapshot is not None else None
    try:protected=backend.protected_ports(read_only=True)
    except (Rejected,OSError,UnicodeError):protected=None
    result['protectedPorts']=sorted(protected) if protected is not None else []
    try:
        rows,parse_issues=parse_profile_catalogue(files,protected,service_names)
        # Re-open trusted path and compare bounded raw bytes, not timestamps.
        reread,second_issues=profile_directory_snapshot()
        require(files==reread and issues==second_issues,'Application profile catalogue changed during read.')
        require(backend.rule_version()==version,'UFW version changed during profile catalogue read.')
        again_services,again_issue=observe_profile_services()
        try:again_protected=backend.protected_ports(read_only=True)
        except (Rejected,OSError,UnicodeError):again_protected=None
        require(again_services==service_snapshot and again_issue==service_issue and again_protected==protected and
                parse_profile_catalogue(reread,again_protected,again_services[0] if again_services is not None else None)==(rows,parse_issues),
                'Installed profile semantics changed during catalogue read.')
    except (Rejected,OSError,UnicodeError,ValueError):
        result['issues']=['catalogue-unavailable-or-changed'];result['serviceSourceSha256']=None;return result
    issues=sorted(set(issues+parse_issues))
    if service_issue is not None:issues.append(service_issue)
    if protected is None:issues.append('management-protection-unqualified')
    if issues:
        for row in rows:row['reasons']=sorted(set(row['reasons']+['catalogue-unqualified']))
    for row in rows:
        row['available']=not row['reasons']
        # A1 deliberately does not infer active/numbered rules from profiles.
        row['activeRuleStatus']='not-inspected'
    result.update(available=not issues,items=rows,issues=sorted(set(issues)),
                  catalogSha256=hashlib.sha256(json.dumps([version,result['serviceSourceSha256'],result['protectedPorts'],[(n,hashlib.sha256(v).hexdigest()) for n,v in sorted(files.items())]],separators=(',',':')).encode()).hexdigest() if not issues else None)
    # Ensure response remains comfortably below fixed agent/API frame cap.
    require(len(json.dumps(result,separators=(',',':')).encode())<=400000,'Application profile catalogue exceeds response limit.')
    return result



def profile_rule_bindings(catalogue):
    if not catalogue.get('available') or not catalogue.get('catalogSha256'):return None
    profiles={}
    for row in catalogue['items']:
        expansion=row.get('numericExpansion')
        if not row.get('available') or not isinstance(expansion,list) or len(expansion)!=1:continue
        item=expansion[0];ports=item.get('ports')
        if item.get('implicitProtocol') or item.get('protocol') not in ('tcp','udp') or not isinstance(ports,list) or len(ports)!=1 or ports[0][0]!=ports[0][1]:continue
        name=row['name']
        require(name not in profiles,'Ambiguous qualified application profile.')
        profiles[name]=dict(applicationProfile=name,profileDefinitionSha256=row['definitionSha256'],
                            profileSourceSha256=row['sourceSha256'],protocol=item['protocol'],portStart=ports[0][0],portEnd=ports[0][0])
    return dict(catalogSha256=catalogue['catalogSha256'],profiles=profiles)


def profile_binding_matches(rule,context):
    if not profile_rule(rule):return True
    if context is None:return False
    expected=context['profiles'].get(rule['applicationProfile'])
    return expected is not None and all(rule.get(k)==v for k,v in expected.items())


def profile_tag(rule):
    # The disposable native probe proved literal apostrophes in the kernel
    # comment for both append and reload; -S escapes them for display.
    return "'dapp_"+rule['applicationProfile'].replace(' ','%20')+"'"



def normalized_rule(data, protected):
    legacy=('family','action','protocol','source','destination','portStart','portEnd')
    require(isinstance(data,dict),'Invalid request fields.')
    extended='sourcePorts' in data or 'destinationPorts' in data
    scoped='direction' in data or 'interface' in data
    routed='inputInterface' in data or 'outputInterface' in data
    annotated='logMode' in data or 'comment' in data
    profile=any(k in data for k in PROFILE_RULE_FIELDS)
    require(not (annotated and profile),'Native application profiles and annotations cannot be combined.')
    fields=legacy+ (('sourcePorts','destinationPorts') if extended else ())+(('direction','interface') if scoped else ())+(('inputInterface','outputInterface') if routed else ())+(('logMode','comment') if annotated else ())+(PROFILE_RULE_FIELDS if profile else ())
    keys(data,fields)
    if annotated:
        require(data['logMode'] in ANNOTATION_MODES,'Unsupported native rule logging mode.')
        comment=normalized_comment(data['comment'])
        if data['logMode']=='none' and comment is None:
            data={k:v for k,v in data.items() if k not in ('logMode','comment')}
            annotated=False
    if profile:
        name=data['applicationProfile']
        require(isinstance(name,str) and PROFILE_NAME.fullmatch(name) and name==name.strip() and name.casefold() not in PROFILE_RESERVED and not name.isdigit() and
                all(isinstance(data[k],str) and re.fullmatch(r'[0-9a-f]{64}',data[k]) for k in PROFILE_RULE_FIELDS[1:]),
                'Invalid or unqualified native application profile identity.')
        require(not extended and not routed,'Application profiles require a single explicit destination port.')
    if scoped:
        require(data['direction'] in ('in','out','route'),'Unsupported host or routed rule direction.')
        require(data['interface'] is None or valid_interface(data['interface']),'Invalid or unsupported interface.')
        if data['direction']=='route':
            require(routed and data['interface'] is None and extended and
                    all(valid_interface(data[k]) and data[k] not in ('all','default') for k in ('inputInterface','outputInterface')) and
                    data['inputInterface']!=data['outputInterface'],
                    'Routed rules require two distinct explicit interfaces and typed port selectors.')
        else:require(not routed,'Host direction cannot have routed interfaces.')
        if data['direction']=='in' and data['interface'] is None:
            data={k:v for k,v in data.items() if k not in ('direction','interface')}
            scoped=False
    else:require(not routed,'Routed interfaces require explicit route direction.')
    family = data['family']
    require(type(family) is int and family in (4, 6), 'Choose IPv4 or IPv6.')
    require(data['action'] in ('allow', 'deny', 'reject'), 'Unsupported action.')
    proto=data['protocol']
    require(proto in PORT_PROTOCOLS+PORTLESS_PROTOCOLS,'Unsupported native UFW protocol.')
    require(not (family==6 and proto in IPV4_ONLY_PROTOCOLS),'This native protocol is IPv4 only.')
    start,end=data['portStart'],data['portEnd']
    if extended:
        require(proto in ('tcp','udp') and start is None and end is None,
                'Typed port sets require explicit TCP/UDP and null legacy bounds.')
        source_ports=normalized_ports(data['sourcePorts'])
        destination_ports=normalized_ports(data['destinationPorts'])
        # Preserve version-1 records and canonical legacy identity where the
        # exact old schema already represents the selector.
        if not source_ports and len(destination_ports)<=1:
            data={k:v for k,v in data.items() if k in legacy or k in ('direction','interface','logMode','comment')}
            data['portStart'],data['portEnd']=destination_ports[0] if destination_ports else (None,None)
        else:
            data=dict(data,sourcePorts=source_ports,destinationPorts=destination_ports)
    elif proto in PORTLESS_PROTOCOLS:
        require(start is None and end is None,'This protocol has no port selector.')
    elif start is None or end is None:
        require(start is None and end is None,'Both port bounds must be null for a portless selector.')
    else:
        require(type(start) is int and type(end) is int and 1<=start<=end<=65535,'Invalid port range.')
        # In UFW 0.36.2-6, any + multiport/range can compile without ANY
        # port match: prohibit BEFORE dry-run/apply, not merely post-verify.
        require(proto!='any' or start==end,'Protocol any accepts one destination port only. Choose TCP or UDP for a range.')
    rule=dict(data,source=normalized_network(data['source'],family),destination=normalized_network(data['destination'],family))
    if annotated:
        require(not route_rule(rule) and proto in ('tcp','udp') and selector_ports(rule,'destination'),
                'Native annotation requires a bounded TCP/UDP host rule.')
    if profile:
        require(rule_direction(rule)=='in' and rule_interface(rule) is None and not route_rule(rule) and
                proto in ('tcp','udp') and type(rule['portStart']) is int and rule['portStart']==rule['portEnd'] and
                ipaddress.ip_network(rule['source']).prefixlen and ipaddress.ip_network(rule['destination']).prefixlen,
                'Application profile requires explicit host IN networks and one bounded TCP/UDP destination port.')
    if route_rule(rule):
        source=ipaddress.ip_network(rule['source']);destination=ipaddress.ip_network(rule['destination'])
        require(rule['protocol'] in ('tcp','udp') and all(selector_ports(rule,side) for side in ('source','destination')) and
                source.prefixlen and destination.prefixlen and not source.overlaps(destination),
                'Routed rules require explicit non-overlapping networks and both bounded TCP/UDP port selectors.')
    require(not affects_protected(rule,protected),'Management/SSH ports are protected in WallForge.')
    return rule


def parse_rule(line):
    match = re.fullmatch(r'\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT) IN\s{2,}(.+)', line)
    if not match:
        return None
    _, destination, action, source = match.groups()
    marked_v6 = '(v6)' in destination or '(v6)' in source
    destination = destination.replace(' (v6)', '')
    source = source.replace(' (v6)', '')
    if ' #' in source or ' #' in destination:
        return None  # Preserve externally annotated rules rather than losing comments.
    port = re.fullmatch(r'(?:(\S+)\s+)?(\d+)(?::(\d+))?/(tcp|udp)', destination)
    if not port:
        return None
    target, start, end, protocol = port.groups()
    try:
        families={ipaddress.ip_network(x,strict=False).version for x in (target,source) if x and x!='Anywhere'}
        if len(families)>1 or (marked_v6 and 4 in families):return None
        family=6 if marked_v6 or 6 in families else 4
        any_net='::/0' if family==6 else '0.0.0.0/0'
        return normalized_rule({'family':family,'action':action.lower(),'protocol':protocol,
                                'source':any_net if source == 'Anywhere' else source,
                                'destination':target or any_net,'portStart':int(start),'portEnd':int(end or start)}, set())
    except (Rejected,ValueError):
        return None


def line_family(line):
    parsed=parse_rule(line)
    if parsed:return parsed['family']
    return 6 if '(v6)' in line or re.search(r'[0-9a-fA-F]*:[0-9a-fA-F]*:',line) else 4


def projection_matches(line,rule):
    """Match the numbered UFW presentation against an already verified tuple.

    Do not infer the family or protocol from the human display independently.
    Normalize explicit addresses and the exact supported interface/log/comment
    suffix; unsupported names or other presentation variants remain opaque.
    """
    match=re.fullmatch(r'\[\s*\d+\]\s+(.+?)\s+(ALLOW|DENY|REJECT) (IN|OUT|FWD)\s{2,}(.+)',line)
    projection='fwd' if route_rule(rule) else rule_direction(rule)
    if not match or match[2].lower()!=rule['action'] or match[3].lower()!=projection:return False
    dest,source=match[1],match[4]
    direction,iface=rule_direction(rule),rule_interface(rule)
    comment=rule.get('comment')
    if comment is not None:
        suffix=' # '+comment
        if not source.endswith(suffix):return False
        source=source[:-len(suffix)].rstrip(' ')
    attributes=[rule['logMode']] if rule.get('logMode','none')!='none' else []
    if direction=='out':attributes.append('out')
    if attributes:
        suffix=' ('+', '.join(attributes)+')'
        if not source.endswith(suffix):return False
        source=source[:-len(suffix)].rstrip(' ')
    if profile_rule(rule):
        suffix=' '+rule['applicationProfile']
        if not dest.endswith(suffix):return False
        try:return normalized_network(dest[:-len(suffix)],rule['family'])==rule['destination'] and normalized_network(source,rule['family'])==rule['source']
        except (Rejected,ValueError):return False
    if route_rule(rule):
        ingress=' on '+rule['inputInterface'];egress=' on '+rule['outputInterface']
        if not source.endswith(ingress) or not dest.endswith(egress):return False
        source=source[:-len(ingress)];dest=dest[:-len(egress)]
    if iface is not None:
        token=' on '+iface
        if direction=='in':
            if not dest.endswith(token):return False
            dest=dest[:-len(token)]
        else:
            if not source.endswith(token):return False
            source=source[:-len(token)]
    family,proto=rule['family'],rule['protocol']
    wildcard='0.0.0.0/0' if family==4 else '::/0'
    both_any=rule['source']==rule['destination']==wildcard
    def clean(value):
        marker=value.endswith(' (v6)')
        if marker:value=value[:-5]
        require(not marker or family==6,'Mixed display family.')
        require(not (family==6 and both_any) or marker,'Missing IPv6 projection marker.')
        return value
    def address(value,expected):
        return normalized_network(wildcard if value in ('','Anywhere') else value,family)==expected
    try:
        dest,source=clean(dest),clean(source)
        if selector_ports(rule,'destination') or selector_ports(rule,'source'):
            def endpoint(value,side):
                ports=selector_ports(rule,side)
                if not ports:return address(value,rule[side])
                token=selector_text(ports)+('/'+proto if proto!='any' else '')
                if value==token:target=''
                elif value.endswith(' '+token):target=value[:-len(token)-1]
                else:return False
                return address(target,rule[side])
            return endpoint(dest,'destination') and endpoint(source,'source')
        def without_proto(value,expected):
            suffix='/'+proto if proto!='any' and (expected!=wildcard or both_any) else ''
            if suffix:
                require(value.endswith(suffix),'Missing protocol projection.')
                value=value[:-len(suffix)]
            return address(value,expected)
        return without_proto(dest,rule['destination']) and without_proto(source,rule['source'])
    except (Rejected,ValueError):return False


def expected_rule_bodies(rule,dport,dst,src):
    """Strict bounded known UFW generated shape, including dual TCP/UDP any.
    The tuple is authoritative only if every persisted kernel command matches.
    """
    proto,action=rule['protocol'],rule['action']
    chain=('ufw6' if rule['family']==6 else 'ufw')+'-user-'+('forward' if route_rule(rule) else 'output' if rule_direction(rule)=='out' else 'input')
    dest,source=selector_ports(rule,'destination'),selector_ports(rule,'source')
    actual_protocols=('tcp','udp') if proto=='any' and dest else (None if proto=='any' else proto,)
    # UFW uses multiport for BOTH sides if either side is a range/list.
    multi=any(len(ports)>1 or any(a!=b for a,b in ports) for ports in (dest,source))
    bodies=[]
    for protocol in actual_protocols:
        expected=['-A',chain]
        iface=rule_interface(rule)
        if route_rule(rule):expected+=['-i',rule['inputInterface'],'-o',rule['outputInterface']]
        elif iface is not None:expected+=['-o' if rule_direction(rule)=='out' else '-i',iface]
        if protocol is not None:expected+=['-p',protocol]
        if multi:
            if dest:expected+=['-m','multiport','--dports',dport]
            if source:expected+=['-m','multiport','--sports',selector_text(source)]
        if ipaddress.ip_network(rule['destination']).prefixlen:expected+=['-d',dst]
        if dest and not multi:expected+=['--dport',dport]
        if ipaddress.ip_network(rule['source']).prefixlen:expected+=['-s',src]
        if source and not multi:expected+=['--sport',selector_text(source)]
        logmode=rule.get('logMode','none')
        if logmode!='none':
            logging=chain.replace('-user-','-user-logging-')
            matched=['-A',logging,*expected[2:]]
            log=matched+(['-m','conntrack','--ctstate','NEW'] if logmode=='log' else [])
            log+=['-m','limit','--limit','3/min','--limit-burst','10','-j','LOG','--log-prefix','[UFW ALLOW] ' if action=='allow' else '[UFW BLOCK] ']
            bodies.extend([log,matched+['-j','RETURN'],expected+['-j',logging]])
        expected+=['-j',{'allow':'ACCEPT','deny':'DROP','reject':'REJECT'}[action]]
        if action=='reject' and protocol=='tcp':expected+=['--reject-with','tcp-reset']
        if profile_rule(rule):expected+=['-m','comment','--comment',profile_tag(rule)]
        bodies.append(expected)
    return bodies


def tuple_candidate(family,entry,body,profiles=None):
    fields=entry.split()
    comment=None
    if len(fields)==8:
        if not re.fullmatch(r'comment=(?:[0-9a-f]{2}){1,96}',fields[-1]):return None
        try:comment=normalized_comment(bytes.fromhex(fields[-1][8:]).decode('utf-8'))
        except (ValueError,Rejected):return None
        fields.pop()
    if len(fields) not in (6,7,9):return None
    action,proto,dport,dst,sport,src=fields[:6]
    logmode='none'
    if '_' in action:
        action,logmode=action.split('_',1)
        if logmode not in ('log','log-all'):return None
    binding=None
    if len(fields)==9:
        dapp,sapp,scope=fields[6:]
        if logmode!='none' or comment is not None or profiles is None or dapp=='-' or sapp!='-' or scope!='in' or sport!='any':return None
        name=dapp.replace('%20',' ')
        if name.replace(' ','%20')!=dapp:return None
        binding=profiles.get(name)
        if binding is None:return None
    else:scope=fields[6] if len(fields)==7 else 'in'
    if action.startswith('route:'):
        action=action[len('route:'):]
        pair=re.fullmatch(r'in_([^!]+)!out_([^!]+)',scope)
        if pair is None or not all(valid_interface(v) for v in pair.groups()):return None
        direction='route';iface=None
    else:
        direction,sep,iface=scope.partition('_')
        if direction not in ('in','out') or (sep and not valid_interface(iface)):return None
        if not sep:iface=None
    def parse_ports(value):
        if value=='any':return []
        require(re.fullmatch(r'[0-9]+(?::[0-9]+)?(?:,[0-9]+(?::[0-9]+)?)*',value) is not None
                and len(value)<=180,'Unsupported port tuple.')
        result=[]
        for token in value.split(','):
            bounds=token.split(':');result.append([int(bounds[0]),int(bounds[-1])])
        canonical=normalized_ports(result)
        require(selector_text(canonical)==value,'Noncanonical port tuple.')
        return canonical
    try:
        dest,source=parse_ports(dport),parse_ports(sport)
        data=dict(family=family,action=action,protocol=proto,source=src,destination=dst,portStart=None,portEnd=None)
        if logmode!='none' or comment is not None:data.update(logMode=logmode,comment=comment)
        if direction!='in' or iface is not None:data.update(direction=direction,interface=iface)
        if direction=='route':data.update(inputInterface=pair[1],outputInterface=pair[2])
        if source or len(dest)>1:
            data.update(sourcePorts=source,destinationPorts=dest)
        elif dest:data['portStart'],data['portEnd']=dest[0]
        if binding is not None:
            if not all(data.get(k)==binding[k] for k in ('protocol','portStart','portEnd')):return None
            data.update({k:binding[k] for k in PROFILE_RULE_FIELDS})
        candidate=normalized_rule(data,set())
        expected=expected_rule_bodies(candidate,dport,dst,src)
        # UFW writer uses one space between tokens and quotes only the fixed
        # LOG prefix. Keep legacy non-logging token comparison, but do not
        # normalize arbitrary escape spellings into trusted logging records.
        if logmode=='none':matches=[line.split() for line in body]==expected
        else:matches=[line.strip() for line in body]==[' '.join('"'+v+'"' if i and b[i-1]=='--log-prefix' else v for i,v in enumerate(b)) for b in expected]
        return candidate if matches else None
    except (Rejected,ValueError):return None


def dry_run_matches(output,rule):
    """Prove the exact generated selector before using an expanded rule.
    UFW dry-run emits a complete family rules section; no status parsing
    or trust in a mere success exit code. Must contain one exact tuple/body.
    """
    inside=False;entry=None;body=[];matches=0
    def matches_entry(entry,body):
        binding={rule['applicationProfile']:{k:rule[k] for k in (*PROFILE_RULE_FIELDS,'protocol','portStart','portEnd')}} if profile_rule(rule) else None
        return entry is not None and tuple_candidate(rule['family'],entry,body,binding)==rule
    for line in output.splitlines():
        if line=='### RULES ###':
            if inside:return False
            inside=True;entry=None;body=[]
        elif line=='### END RULES ###':
            if not inside:return False
            matches+=int(matches_entry(entry,body));inside=False;entry=None;body=[]
        elif inside and line.startswith('### tuple ### '):
            matches+=int(matches_entry(entry,body));entry=line[len('### tuple ### '):];body=[]
        elif inside and line.strip():
            if entry is None or not line.startswith('-A '):return False
            body.append(line)
    return not inside and matches==1


def tuple_rows(snapshot, lines, profiles=None):
    """Align UFW 0.36.2 persisted tuple records with its numbered projection.

    UFW groups named application rules, so a count mismatch is not safely
    indexable. Unknown/malformed projections never become writable rules.
    """
    tuples=[]
    for family,name in ((4,'user.rules'),(6,'user6.rules')):
        record=snapshot[name]
        data=base64.b64decode(record['data'],validate=True).decode('utf-8',errors='strict')
        inside=False
        sections=0
        for line in data.splitlines():
            if line=='### RULES ###':
                require(not inside and sections==0,'Unrecognized UFW rules section.')
                inside=True;sections+=1
            elif line=='### END RULES ###':
                require(inside,'Unrecognized UFW rules section.')
                inside=False
            elif inside and line.startswith('### tuple ### '):
                tuples.append((family,line[len('### tuple ### '):],[]))
            elif inside and line.strip():
                require(tuples and tuples[-1][0]==family and line.startswith('-A '),
                        'Unrecognized UFW rule file record.')
                tuples[-1][2].append(line)
        require(not inside and sections==1,'Unrecognized UFW rules section.')
    # Each simple rule must have one tuple and its exact semantic display.
    if len(tuples)!=len(lines):
        return [(None,None,None) for _ in lines]
    result=[]
    for (family,entry,body),line in zip(tuples,lines):
        candidate=tuple_candidate(family,entry,body,profiles)
        rule=candidate if candidate is not None and projection_matches(line,candidate) else None
        result.append((family,rule,[entry,body]))
    return result



def profile_references(snapshot):
    """Include opaque native application tuple/body/tag references anywhere
    in the durable files; never guess a group from numbered status."""
    for name in FILES:
        raw=base64.b64decode(snapshot[name]['data'],validate=True).decode('utf-8','strict')
        for line in raw.splitlines():
            stripped=line.strip()
            if re.match(r'^###\s+tuple\s+###\s+',stripped):
                entry=re.sub(r'^###\s+tuple\s+###\s+','',stripped).split(' comment=',1)[0].split()
                if len(entry)>=8:return True
            if stripped and not stripped.startswith(('#',':')) and re.search(r'(?<![A-Za-z0-9_-])ufw6?-user-(?:input|output|forward|logging-input|logging-output|logging-forward)(?![A-Za-z0-9_-])',stripped) and re.search(r'(?<!\S)(?:--comment|(?:-m|--match)\s+comment)(?!\S)',stripped):
                return True
    return False


def route_references(snapshot):
    """Recognize native and opaque routed tuple/body references anywhere in the
    persisted family files. Only a bare chain declaration is not a rule.
    This intentionally does not depend on column-zero or short -A spelling.
    """
    refs={}
    for family,name in ((4,'user.rules'),(6,'user6.rules')):
        raw=base64.b64decode(snapshot[name]['data'],validate=True).decode('utf-8','strict')
        require('\x00' not in raw,'Unsupported UFW rule file record.')
        tuples=[];bodies=[]
        for line in raw.split('\n'):
            line=line.strip(' \t\r')
            if match:=re.match(r'^###\s+tuple\s+###\s+(route\s*:.*)$',line):
                tuples.append(match[1]);continue
            if not line or line.startswith('#'):continue
            if re.fullmatch(r':ufw6?-user-forward - \[\d+:\d+\]',line):continue
            if re.search(r'(?<![A-Za-z0-9_-])(?:ufw6?-user-forward|FORWARD)(?![A-Za-z0-9_-])',line):
                bodies.append(line.split())
        refs[family]=(tuples,bodies)
    return refs


def route_snapshot_rules(snapshot,entries):
    """Correlate every routed reference (including opaque forms) to a fully
    verified tuple, generated body and numbered projection, in family order.
    Unrecognized routed records are preserved but cannot be safely reloaded.
    """
    refs=route_references(snapshot);result={4:[],6:[]}
    for family in (4,6):
        rows=[(r,record) for f,r,record in entries if f==family and route_rule(r)]
        tuples=[record[0] for _,record in rows]
        bodies=[line.split() for _,record in rows for line in record[1]]
        require(refs[family]==(tuples,bodies),'Opaque or unverified routed rule file; use local console.')
        result[family]=[r for r,_ in rows]
    return result


def live_route_rule(family,line):
    """Parse only the canonical kernel listing of our bounded FORWARD rules.
    Compare semantic tuple and order, not the persistence argv order.
    Reject unknown matches/options rather than inferring safety.
    """
    tokens=line.split()
    chain=('ufw' if family==4 else 'ufw6')+'-user-forward'
    require(tokens[:2]==['-A',chain],'Unrecognized live routed body.')
    options={};modules=[]
    known={'-s','-d','-i','-o','-p','--sport','--dport','--sports','--dports','-j','--reject-with'}
    for index in range(2,len(tokens),2):
        require(index+1<len(tokens),'Truncated live routed body.')
        key,value=tokens[index:index+2]
        if key=='-m':modules.append(value);continue
        require(key in known and key not in options,'Unknown or duplicate live routed option.')
        options[key]=value
    require(all(key in options for key in ('-s','-d','-i','-o','-p','-j')),'Incomplete live routed body.')
    protocol=options['-p'];action={'ACCEPT':'allow','DROP':'deny','REJECT':'reject'}.get(options['-j'])
    require(protocol in ('tcp','udp') and action is not None,'Unsupported live routed protocol/action.')
    multi='--sports' in options or '--dports' in options
    source_key,dest_key=('--sports','--dports') if multi else ('--sport','--dport')
    require(source_key in options and dest_key in options and
            not any(key in options for key in (('--sport','--dport') if multi else ('--sports','--dports'))),
            'Invalid live routed port selectors.')
    require(all(m in ('multiport',protocol) for m in modules) and modules.count(protocol)<=1 and
            modules.count('multiport')==(2 if multi else 0),'Unexpected live routed match module.')
    reject=options.get('--reject-with')
    default_reject='icmp-port-unreachable' if family==4 else 'icmp6-port-unreachable'
    require((action!='reject' and reject is None) or (action=='reject' and
            (reject=='tcp-reset' if protocol=='tcp' else reject in (None,default_reject))),
            'Unexpected live routed reject target.')
    def ports(value):
        require(re.fullmatch(r'[0-9]+(?::[0-9]+)?(?:,[0-9]+(?::[0-9]+)?)*',value) is not None and len(value)<=180,
                'Invalid live routed port tuple.')
        intervals=[[int(p.split(':')[0]),int(p.split(':')[-1])] for p in value.split(',')]
        normalized=normalized_ports(intervals)
        require(selector_text(normalized)==value,'Noncanonical live routed port tuple.')
        return normalized
    src,dst=ports(options[source_key]),ports(options[dest_key])
    require(multi==any(len(p)>1 or any(a!=b for a,b in p) for p in (src,dst)),
            'Unexpected live routed selector module.')
    return normalized_rule(dict(family=family,action=action,protocol=protocol,source=options['-s'],destination=options['-d'],
        portStart=None,portEnd=None,sourcePorts=src,destinationPorts=dst,direction='route',interface=None,
        inputInterface=options['-i'],outputInterface=options['-o']),set())



def annotation_references(snapshot):
    """Opaque persisted annotations also need a qualified reload; reject any
    unsupported tuple/body rather than rewrite it through a guessed schema."""
    for name in FILES:
        raw=base64.b64decode(snapshot[name]['data'],validate=True).decode('utf-8','strict')
        for line in raw.splitlines():
            line=line.strip()
            if re.match(r'^###\s+tuple\s+###\s+\S+_\S+\s',line) or (
                re.match(r'^###\s+tuple\s+###\s',line) and re.search(r'\scomment\s*=',line)):
                return True
            if line and not line.startswith(('#',':')) and re.search(r'(?<![A-Za-z0-9_-])ufw6?-user-logging-(?:input|output|forward)(?![A-Za-z0-9_-])',line):
                return True
    return False


def owned_logging_chains(family,output):
    prefix='ufw' if family==4 else 'ufw6'
    names={prefix+'-user-logging-'+d for d in ('input','output','forward')}
    return [line for line in output.splitlines() if '-user-logging-' in line and (tokens:=shlex.split(line,comments=False)) and
            tokens[0] in ('-A','--append') and len(tokens)>1 and
            (tokens[1] in names or any(tokens[i] in ('-j','-g','--jump','--goto') and tokens[i+1] in names for i in range(2,len(tokens)-1)))]


def canonical_host_body(family,tokens):
    """Compare exact match options, retaining match-module order (notably
    NEW before stateful rate limit) and every actual rule's chain order."""
    require(tokens[0]=='-A' and len(tokens)>=4 and len(tokens)%2==0,'Unsupported owned host rule body.')
    options={};modules=[]
    allowed={'-s','-d','-i','-o','-p','--sport','--dport','--sports','--dports','-j','--reject-with','--ctstate','--limit','--limit-burst','--log-prefix'}
    for i in range(2,len(tokens),2):
        k,v=tokens[i:i+2]
        if k=='-m':modules.append(v);continue
        require(k in allowed and k not in options,'Unsupported or duplicate owned host match.')
        if k in ('-s','-d'):v=normalized_network(v,family)
        if k=='--limit' and v=='3/minute':v='3/min'
        options[k]=v
    proto=options.get('-p')
    if proto in ('tcp','udp') and proto in modules:
        require(modules.count(proto)==1 and any(k in options for k in ('--sport','--dport')),
                'Unexpected explicit protocol module.')
        modules.remove(proto)
    if options.get('-j')=='REJECT' and proto!='tcp' and options.get('--reject-with')==('icmp-port-unreachable' if family==4 else 'icmp6-port-unreachable'):
        del options['--reject-with']
    return [tokens[1],sorted(options.items()),modules]


def annotation_host_snapshot(family,output,entries,snapshot):
    """Qualify all owned host primary/logging chains, with no opaque host
    entries or routed logging extensions, and return their ordered raw image."""
    prefix='ufw' if family==4 else 'ufw6'
    names=[prefix+'-user-'+d for d in ('input','output','logging-input','logging-output','logging-forward')]
    expected={n:[] for n in names};persisted=[]
    for f,r,record in entries:
        if f!=family:continue
        require(r is not None,'Opaque UFW rule prevents annotation reload qualification.')
        if route_rule(r):continue
        for line in record[1]:
            body=shlex.split(line,comments=False)
            require(body[1] in expected,'Unsupported persisted host chain.')
            expected[body[1]].append(canonical_host_body(family,body))
            persisted.append(line)
    raw=base64.b64decode(snapshot['user.rules' if family==4 else 'user6.rules']['data'],validate=True).decode('utf-8','strict')
    owned_refs=[]
    for line in raw.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith(('#',':')):continue
        if any(re.search(r'(?<![A-Za-z0-9_-])'+re.escape(name)+r'(?![A-Za-z0-9_-])',stripped) for name in names):
            owned_refs.append(line)
    require(owned_refs==persisted,'Unsupported persisted host or logging chain reference.')
    actual={n:[] for n in names}; declarations=[]
    for line in output.splitlines():
        tokens=shlex.split(line,comments=False)
        if not tokens:continue
        if tokens[0]=='-N' and len(tokens)==2 and tokens[1] in names:
            declarations.append(tokens[1])
        if tokens[0] in ('-A','--append') and len(tokens)>=2 and tokens[1] in names:
            require(tokens[0]=='-A' and len(line)<=1024,'Unsupported owned host chain listing.')
            actual[tokens[1]].append(line)
    require(sorted(declarations)==sorted(names) and all(len(lines)<=4*MAX_RULES for lines in actual.values()),'Owned host/logging chain unavailable.')
    require(all(shlex.split(line,comments=False)[1] in names for line in owned_logging_chains(family,output)),
            'Unverified external jump into an owned logging chain.')
    for name in names:
        require([canonical_host_body(family,shlex.split(l,comments=False)) for l in actual[name]]==expected[name],
                'Live host/logging body or chain order differs from verified UFW rule preimage.')
    return actual


def has_live_owned_route_entries(output):
    """Fixed iptables -S output, not arbitrary nftables certification.
    Only source rules in the two owned user-forward chains count, not the
    normal UFW before-forward jump TO an empty user-forward chain.
    """
    lines=[line.split() for line in output.splitlines() if line.strip()]
    policies=[tokens for tokens in lines if tokens[0]=='-P']
    require(len(policies)==3 and {p[1] for p in policies if len(p)==3 and p[2] in ('DROP','ACCEPT')}=={'INPUT','OUTPUT','FORWARD'},
            'Live filter-table policy unavailable; use local console.')
    for tokens in lines:
        require(tokens[0] in ('-P','-N','-A','--append') and len(tokens)>=2,'Unrecognized live filter-table listing.')
        if tokens[0] in ('-A','--append') and tokens[1] in ('ufw-user-forward','ufw6-user-forward'):
            return True
    return False


def has_live_owned_profile_entries(output):
    """Refuse any direct native/custom comment match in UFW-owned user
    primary chains without a qualified profile guard, even live-only."""
    for line in output.splitlines():
        tokens=line.split()
        if len(tokens)>=2 and tokens[0] in ('-A','--append') and re.fullmatch(r'ufw6?-user-(?:input|output|forward|logging-input|logging-output|logging-forward)',tokens[1]):
            if '--comment' in tokens or any(tokens[i] in ('-m','--match') and tokens[i+1]=='comment' for i in range(2,len(tokens)-1)):return True
    return False


def canonical_profile_host_body(family,tokens,live=False):
    """Verified native body semantics only. Actual UFW0.36.2-6 probe proved
    literal apostrophes in the app comment, escaped by iptables -S display;
    decode only that exact vendor tag spelling, never arbitrary shell text."""
    require(len(tokens)>=4 and len(tokens)%2==0 and tokens[0]=='-A','Unsupported owned host rule body.')
    options={};modules=[]
    known={'-s','-d','-i','-o','-p','--sport','--dport','--sports','--dports','-j','--reject-with','--comment'}
    for i in range(2,len(tokens),2):
        k,v=tokens[i:i+2]
        if k=='-m':modules.append(v);continue
        require(k in known and k not in options,'Unsupported or duplicate owned host match.')
        if k in ('-s','-d'):v=normalized_network(v,family)
        if k=='--comment':
            if live:
                require(v.startswith(chr(92)+"'dapp_") and v.endswith(chr(92)+"'"),'Unsupported live application tag display.')
                v="'"+v[2:-2]+"'"
            require(re.fullmatch(r"'dapp_[A-Za-z0-9_.+%\-]+'",v) is not None,'Unsupported application tag.')
        options[k]=v
    proto=options.get('-p')
    if proto in ('tcp','udp') and proto in modules:
        require(modules.count(proto)==1 and any(k in options for k in ('--sport','--dport')),
                'Unexpected explicit protocol module.')
        modules.remove(proto)
    if options.get('-j')=='REJECT' and proto!='tcp' and options.get('--reject-with')==('icmp-port-unreachable' if family==4 else 'icmp6-port-unreachable'):
        del options['--reject-with']
    return [tokens[1],sorted(options.items()),modules]


def profile_host_chains(family,output):
    prefix='ufw' if family==4 else 'ufw6'
    names=[prefix+'-user-'+d for d in ('input','output','logging-input','logging-output','logging-forward')]
    actual={n:[] for n in names};declared=[]
    for line in output.splitlines():
        tokens=line.split()
        if not tokens:continue
        if tokens[0]=='-N' and len(tokens)==2 and tokens[1] in names:declared.append(tokens[1])
        if tokens[0] in ('-A','--append') and len(tokens)>=2:
            if tokens[1] in names:
                require(tokens[0]=='-A' and len(line)<=1024,'Unsupported owned host chain listing.')
                actual[tokens[1]].append(line)
            # Direct jumps/gotos to user logging chains are outside A2.
            if any(tokens[i] in ('-j','-g','--jump','--goto') and tokens[i+1] in names[2:] for i in range(2,len(tokens)-1)):
                raise Rejected('Unverified per-rule logging reference; use local console.')
    require(sorted(declared)==sorted(names) and all(len(lines)<=MAX_RULES*2 for lines in actual.values()),
            'Owned host/logging chain unavailable.')
    require(all(not actual[n] for n in names[2:]),'Per-rule logging is outside this application profile qualification.')
    return actual


def profile_host_snapshot(family,output,entries,snapshot):
    """Verify every ordered owned host body, no opaque records or extra
    persisted references. P2B FORWARD proof remains a separate check."""
    actual=profile_host_chains(family,output)
    expected={name:[] for name in actual};persisted=[]
    for f,r,record in entries:
        if f!=family:continue
        require(r is not None,'Opaque UFW rule prevents application-profile reload qualification.')
        if route_rule(r):continue
        for line in record[1]:
            body=line.split()
            require(len(body)>=2 and body[1] in expected,'Unsupported persisted host chain.')
            expected[body[1]].append(canonical_profile_host_body(family,body))
            persisted.append(line)
    raw=base64.b64decode(snapshot['user.rules' if family==4 else 'user6.rules']['data'],validate=True).decode('utf-8','strict')
    refs=[]
    for line in raw.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith(('#',':')):continue
        if any(re.search(r'(?<![A-Za-z0-9_-])'+re.escape(name)+r'(?![A-Za-z0-9_-])',stripped) for name in expected):
            refs.append(line)
    require(refs==persisted,'Unsupported persisted host/profile chain reference.')
    for name in expected:
        require([canonical_profile_host_body(family,shlex.split(l,comments=False),live=True) for l in actual[name]]==expected[name],
                'Live host/application body or chain order differs from exact UFW preimage.')
    return actual


def stock_live_filter(family,output):
    """Read-only stock built-in policies + the generated default-policy
    chains, and return the exact ordered live user-forward body listing.
    An arbitrary external earlier chain is not certified by this check.
    """
    lines=output.splitlines();prefix='ufw' if family==4 else 'ufw6'
    policies=['-P INPUT DROP','-P OUTPUT ACCEPT','-P FORWARD DROP']
    require(sorted(l for l in lines if l.startswith('-P '))==sorted(policies),
            'Live firewall default policies differ from stock UFW configuration.')
    def chain(name,expected=None):
        require(lines.count('-N '+name)==1,'Required live UFW chain unavailable.')
        result=[l for l in lines if l.startswith('-A '+name+' ')]
        require(len(result)<=MAX_RULES and all(len(l)<=1024 for l in result),'Oversized live UFW policy chain.')
        if expected is not None:require(result==expected,'Live UFW default-policy chain differs from stock configuration.')
        return result
    for direction,target in (('input','DROP'),('output','ACCEPT'),('forward','DROP')):
        chain(prefix+'-reject-'+direction,[])
        name=prefix+'-track-'+direction
        chain(name,[] if target=='DROP' else ['-A '+name+' -p '+p+' -m conntrack --ctstate NEW -j ACCEPT' for p in ('tcp','udp')])
        name=prefix+'-skip-to-policy-'+direction
        chain(name,['-A '+name+' -j '+target])
    return chain(prefix+'-user-forward')


def structured_rows(snapshot,lines,protected,entries):
    digest=fingerprint(snapshot,lines)
    output=[]
    for index,(line,entry) in enumerate(zip(lines,entries),1):
        family,rule,record=entry
        # Identity is snapshot-bound, position-bound and content-bound. It is not
        # a promise of identity across an external reorder or another transaction.
        identity=hashlib.sha256(json.dumps([digest,index,family,record,line],
            separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
        protected_rule=rule is None or affects_protected(rule,protected)
        port=port_display(rule)
        output.append(dict(position=index,identity=identity,
            family={4:'ipv4',6:'ipv6'}.get(family,'unknown'),
            action=rule['action'] if rule else None,protocol=rule['protocol'] if rule else None,
            direction=rule_direction(rule) if rule else None,interface=rule_interface(rule) if rule else None,
            inputInterface=rule['inputInterface'] if route_rule(rule) else None,outputInterface=rule['outputInterface'] if route_rule(rule) else None,
            source=rule['source'] if rule else None,destination=rule['destination'] if rule else None,
            sourcePort=port_display(rule,'source'),destinationPort=port,enabled=True,
            manageable=rule is not None,protected=protected_rule,rule=rule,
            reason=('Unsupported or unverified UFW rule; use local console.' if rule is None else
                    'Management/SSH ports are protected.' if protected_rule else None),
            raw=line if rule is None else None))
    return dict(snapshot=digest,rules=output,toggleSupported=False)

def overlaps(a,b):
    if a['family']!=b['family'] or rule_direction(a)!=rule_direction(b):return False
    if route_rule(a) and (a['inputInterface']!=b['inputInterface'] or a['outputInterface']!=b['outputInterface']):return False
    ai,bi=rule_interface(a),rule_interface(b)
    if ai is not None and bi is not None and ai!=bi:return False
    def protocols(rule):
        if rule['protocol']=='any':
            return None if not selector_ports(rule,'destination') else {'tcp','udp'}
        return {rule['protocol']}
    ap,bp=protocols(a),protocols(b)
    if ap is not None and bp is not None and not ap.intersection(bp):return False
    for side in ('source','destination'):
        ap,bp=selector_ports(a,side),selector_ports(b,side)
        if ap and bp and not any(x<=v and u<=y for x,y in ap for u,v in bp):return False
    return (ipaddress.ip_network(a['source']).overlaps(ipaddress.ip_network(b['source']))
            and ipaddress.ip_network(a['destination']).overlaps(ipaddress.ip_network(b['destination'])))


def run_fixed(binary, args, timeout=12):
    # Absolute executable paths and isolated environment; never use a shell.
    proc = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=2s',f'{timeout}s',binary,*args],
                          env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        # Diagnostic stays in the root-managed journal; never return host stderr to the remote API.
        print(json.dumps({'event':'host-command-failed','binary':binary,'args':args,'exit':proc.returncode,
                          'stderr':proc.stderr[:2048].decode('utf-8',errors='replace')},sort_keys=True),flush=True)
        if binary == '/usr/bin/apt-cache':
            diagnostic = proc.stderr.lower()
            raise AptPolicyFailed(proc.returncode == 100 and (b'cache is out of sync' in diagnostic or b"can't x-ref a package file" in diagnostic))
        raise Rejected('Host command failed; inspect local system journal.')
    require(len(proc.stdout) <= 262144, 'Host output exceeds safe limit.')
    return proc.stdout.decode('utf-8', errors='strict')


def ensure_sshd_runtime(run=pathlib.Path('/run')):
    """Provision only OpenSSH's fixed runtime directory without following links.

    Socket activation does not create ssh.service's RuntimeDirectory before sshd starts;
    ssh.service stop can also remove it. /run is already writable by the hardened agent.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        parent_fd = os.open(run, flags)
        try:
            parent = os.fstat(parent_fd)
            require(parent.st_uid == 0 and parent.st_gid == 0 and not parent.st_mode & 0o022,
                    'Untrusted SSH runtime parent directory.')
            created = False
            try:
                os.mkdir('sshd', 0o755, dir_fd=parent_fd)
                created = True
            except FileExistsError:
                pass
            child_fd = os.open('sshd', flags, dir_fd=parent_fd)
            try:
                child = os.fstat(child_fd)
                require(child.st_uid == 0 and child.st_gid == 0 and not child.st_mode & 0o022,
                        'Untrusted SSH runtime directory.')
                if created:
                    os.fchmod(child_fd, 0o755)  # agent UMask=0077; only newly created inode
            finally:
                os.close(child_fd)
        finally:
            os.close(parent_fd)
    except OSError as exc:
        raise Rejected('Could not securely establish SSH runtime directory.') from exc


class Backend:
    def __init__(self, path=UFW):
        self.path = path

    def snapshot(self):
        result = {}
        for name in FILES:
            path = self.path / name
            info=path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022 and info.st_size<=MAX_FILE,
                    'Unsupported, untrusted or oversized UFW rules file.')
            result[name] = {'data':base64.b64encode(path.read_bytes()).decode('ascii'),'mode':stat.S_IMODE(info.st_mode),'gid':info.st_gid}
        return result

    def profile_context(self):
        return profile_rule_bindings(profile_catalogue(self))

    def entries(self,snapshot,lines,profile_context=None):
        if self.has_profiles(snapshot) and profile_context is None:profile_context=self.profile_context()
        return tuple_rows(snapshot,lines,profile_context['profiles'] if profile_context is not None else None)

    def state(self):
        data = run_fixed('/usr/sbin/ufw', ['status','numbered'])
        states = [line.strip() for line in data.splitlines() if line.startswith('Status: ')]
        require(states in (['Status: active'], ['Status: inactive']), 'Unknown UFW state.')
        return states[0].split(': ')[1]

    def toggle_snapshot(self):
        snapshot = self.snapshot()
        path = self.path / 'ufw.conf'
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_size <= MAX_FILE, 'Untrusted UFW config.')
        snapshot['ufw.conf'] = {'data':base64.b64encode(path.read_bytes()).decode('ascii'),'mode':stat.S_IMODE(info.st_mode),'gid':info.st_gid}
        return snapshot

    @staticmethod
    def has_routed_rules(snapshot):
        # Robustly include opaque native route markers and direct/alternate
        # FORWARD chain body spellings; an undecodable snapshot fails closed.
        try:return any(tuples or bodies for tuples,bodies in route_references(snapshot).values())
        except (Rejected,ValueError,TypeError,KeyError,UnicodeError):return True

    @staticmethod
    def has_annotations(snapshot):
        try:return annotation_references(snapshot)
        except (Rejected,ValueError,TypeError,KeyError,UnicodeError):return True

    @staticmethod
    def has_profiles(snapshot):
        try:return profile_references(snapshot)
        except (Rejected,ValueError,TypeError,KeyError,UnicodeError):return True

    def has_live_profiles(self):
        return any(has_live_owned_profile_entries(run_fixed(binary,['-S'],timeout=5))
                   for binary in ('/usr/sbin/iptables','/usr/sbin/ip6tables'))

    def has_live_annotations(self):
        return any(owned_logging_chains(f,run_fixed(binary,['-S'],timeout=5))
                   for f,binary in ((4,'/usr/sbin/iptables'),(6,'/usr/sbin/ip6tables')))

    def has_live_forward(self):
        return any(has_live_owned_route_entries(run_fixed(binary,['-S'],timeout=5))
                   for binary in ('/usr/sbin/iptables','/usr/sbin/ip6tables'))

    def has_live_routed_rules(self):
        for f,binary in ((4,'/usr/sbin/iptables'),(6,'/usr/sbin/ip6tables')):
            output=run_fixed(binary,['-S'],timeout=5)
            if has_live_owned_route_entries(output) or owned_logging_chains(f,output) or has_live_owned_profile_entries(output):return True
        return False

    def require_no_live_routed_rules(self):
        try:present=self.has_live_routed_rules()
        except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
            raise LiveRouteUnverified('Unable to verify live UFW user-forward, logging or application profile chains; use local console.') from exc
        if present:raise LiveRouteUnverified('Unverified live UFW user-forward, per-rule logging or application profile entries; resolve via local console before mutation.')

    def require_inactive_owned_chains_empty(self):
        for family,binary in ((4,'/usr/sbin/iptables'),(6,'/usr/sbin/ip6tables')):
            output=run_fixed(binary,['-S'],timeout=5)
            require(not has_live_owned_route_entries(output) and not owned_logging_chains(family,output) and not has_live_owned_profile_entries(output),
                    'Inactive firewall still has owned routed, logging or profile entries.')
            names={('ufw' if family==4 else 'ufw6')+'-user-'+d for d in ('input','output','forward','logging-input','logging-output','logging-forward')}
            for line in output.splitlines():
                tokens=shlex.split(line,comments=False)
                if tokens and tokens[0] in ('-A','--append'):
                    require(len(tokens)>1 and tokens[1] not in names and not any(tokens[i] in ('-j','-g','--jump','--goto') and tokens[i+1] in names for i in range(2,len(tokens)-1)),
                            'Inactive firewall still has owned host chain references.')

    def restore_toggle_files(self, snapshot):
        require(set(snapshot)==set(FILES)|{'ufw.conf'}, 'Invalid toggle preimage.')
        self.restore_files({name:snapshot[name] for name in FILES})
        record=snapshot['ufw.conf'];keys(record,('data','mode','gid'))
        data=base64.b64decode(record['data'],validate=True)
        mode,gid=record['mode'],record['gid']
        require(len(data)<=MAX_FILE and type(mode) is int and 0<=mode<=0o777 and not mode&0o022 and type(gid) is int and gid>=0,'Invalid rollback config.')
        write_atomic(self.path/'ufw.conf',data,mode,gid)

    def toggle(self, target):
        require(target in ('active','inactive'), 'Invalid firewall state.')
        self.require_no_live_routed_rules()
        run_fixed('/usr/sbin/ufw',['--force','enable'] if target=='active' else ['disable'])
        require(self.state()==target,'Firewall state did not change.')

    def restore_toggle(self,snapshot,target):
        self.restore_toggle_files(snapshot)
        self.toggle(target)
        self.restore_toggle_files(snapshot)
        require(self.state()==target and self.toggle_snapshot()==snapshot,'Firewall state rollback differs from preimage.')
        self.require_no_live_routed_rules()

    def status(self):
        data = run_fixed('/usr/sbin/ufw', ['status','numbered'])
        require(any(line.strip() == 'Status: active' for line in data.splitlines()), 'UFW must already be active.')
        lines = [line.strip() for line in data.splitlines() if re.match(r'^\s*\[\s*\d+\]', line)]
        require(len(lines) <= MAX_RULES and all(len(line) <= 512 for line in lines), 'Too many or oversized firewall rules.')
        require(all(int(re.match(r'^\[\s*(\d+)\]', line)[1]) == i for i, line in enumerate(lines, 1)), 'Unexpected rule numbering.')
        return lines

    def protected_ports(self,read_only=False):
        ports = {22, 5443}
        sshd = pathlib.Path('/usr/sbin/sshd')
        if sshd.exists():
            if not read_only:ensure_sshd_runtime()
            output = run_fixed(str(sshd), ['-T'])
            configured = [int(match[1]) for line in output.splitlines() if (match := re.fullmatch(r'port ([0-9]+)', line))]
            require(configured, 'Could not establish SSH listening ports.')
            ports.update(configured)
        # Also account for socket activation or custom sshd invocation, where effective port may differ.
        listen = run_fixed('/usr/bin/ss', ['-H','-ltnp'])
        for line in listen.splitlines():
            if 'sshd' in line or 'systemd' in line:
                match = re.search(r':(\d+)\s+\S+\s+users:', line)
                if match:
                    ports.add(int(match[1]))
        return ports

    def rule_version(self):
        try:return run_fixed('/usr/bin/dpkg-query',['-W','-f=${Version}','ufw'],timeout=5).strip()
        except (Rejected,OSError,UnicodeError):return None

    def rule_interfaces(self):
        try:
            values=socket.if_nameindex()
            require(len(values)<=256,'Too many network interfaces.')
            result={name:index for index,name in values if valid_interface(name) and type(index) is int and index>0}
            return result
        except (OSError,Rejected):return None

    def interface_bindings(self,*rules):
        names={name for r in rules for name in rule_link_names(r)}
        if not names:return {}
        interfaces=self.rule_interfaces()
        require(interfaces is not None and all(n in interfaces for n in names),'Specific interface unavailable. Refresh inventory.')
        return {n:interfaces[n] for n in sorted(names)}

    def route_reload_policy(self):
        def read(path,inactive_hook=False):
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                info=os.fstat(f.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022 and info.st_size<=65536,
                        'Untrusted UFW reload policy.')
                require(not inactive_hook or not info.st_mode&0o111,
                        'Executable UFW init hook is not qualified for routed changes.')
                raw=f.read(65537)
            require(len(raw)<=65536,'Oversized UFW reload policy.')
            return raw.decode('utf-8','strict')
        try:
            # Ubuntu's qualified UFW 0.36.2-6 postinst installs both default
            # hooks at mode 0640. ufw-init only runs executable hooks. Permit
            # absent hooks or exact inactive stock copies, never custom,
            # executable, symlinked or untrusted files. Bind presence/content.
            hooks={}
            for name in ('before.init','after.init'):
                try:actual=read('/etc/ufw/'+name,inactive_hook=True)
                except FileNotFoundError:hooks[name]=None;continue
                require(actual==read('/usr/share/ufw/'+name,inactive_hook=True),
                        'Custom UFW init hook is not qualified for routed changes.')
                hooks[name]=actual
            policy=route_reload_policy(read('/etc/default/ufw'),read('/etc/ufw/sysctl.conf'),read('/etc/ufw/ufw.conf'))
            # A user-forward match alone cannot qualify an arbitrary earlier
            # before/after framework or NAT rule. This initial route phase
            # requires the exact installed distro stock framework files.
            framework={}
            for name in ('before.rules','before6.rules','after.rules','after6.rules'):
                actual=read('/etc/ufw/'+name)
                require(actual==read('/usr/share/ufw/iptables/'+name),'Custom UFW framework is not qualified for routed changes.')
                framework[name]=actual
            policy['digest']=hashlib.sha256(json.dumps([policy['digest'],framework,hooks],sort_keys=True,separators=(',',':')).encode()).hexdigest()
            return policy
        except (OSError,Rejected,UnicodeError):return None

    def route_live_snapshot(self,policy,host=False):
        require(policy is not None and qualified_ufw_version(self.rule_version()),
                'Qualified UFW reload configuration unavailable.')
        # Fixed, bounded read-only procfs and filter-table inspection.
        # UFW's reload reapplies these values; refuse drift rather than write
        # it back to stock without previewing an independent global change.
        for key,value in STOCK_ROUTE_SYSCTLS.items():
            try:
                with (pathlib.Path('/proc/sys')/key).open('rb') as f:actual=f.read(8).strip()
            except OSError as exc:raise Rejected('Live UFW reload sysctl setting unavailable.') from exc
            require(actual==value.encode('ascii'),'Live UFW reload sysctl differs from stock configuration.')
        outputs={str(f):run_fixed(binary,['-S'],timeout=5) for f,binary in ((4,'/usr/sbin/iptables'),(6,'/usr/sbin/ip6tables'))}
        routes={f:stock_live_filter(int(f),output) for f,output in outputs.items()}
        if host:return routes,outputs
        require(not any(owned_logging_chains(int(f),output) or has_live_owned_profile_entries(output) for f,output in outputs.items()),
                'Live logging or application profile chains require qualified host reload proof.')
        return routes

    def route_guard(self,snapshot,lines,host=False,profile=False):
        require(not (host and profile),'Mixed annotation and application profile reload is unsupported.')
        policy=self.route_reload_policy()
        if profile:
            require(not self.has_annotations(snapshot) and not self.has_routed_rules(snapshot),'Application profile cannot coexist with annotations or routed rules.')
            context=self.profile_context()
            require(context is not None,'Trusted application profile catalogue unavailable.')
            live,outputs=self.route_live_snapshot(policy,host=True)
            require(not any(live.values()),'Application profile cannot coexist with live routed rules.')
            entries=self.entries(snapshot,lines,context)
        elif host:
            require(not self.has_profiles(snapshot),'Annotations cannot coexist with application profiles.')
            live,outputs=self.route_live_snapshot(policy,host=True)
            require(not any(has_live_owned_profile_entries(output) for output in outputs.values()),'Unqualified live application profile entries.')
            entries=self.entries(snapshot,lines)
        else:
            require(not self.has_annotations(snapshot) and not self.has_profiles(snapshot),'Owned annotation or application profile requires exact host guard.')
            live=self.route_live_snapshot(policy)
            entries=self.entries(snapshot,lines)
        expected=route_snapshot_rules(snapshot,entries)
        for family in (4,6):
            require([live_route_rule(family,line) for line in live[str(family)]]==expected[family],
                    'Live routed FORWARD chain/order differs from verified UFW rule preimage.')
        result=dict(reloadPolicyDigest=policy['digest'],chains=live)
        if profile:
            result.update(profileCatalogSha256=context['catalogSha256'],hostChains={f:profile_host_snapshot(int(f),output,entries,snapshot) for f,output in outputs.items()})
        elif host:result['hostChains']={f:annotation_host_snapshot(int(f),output,entries,snapshot) for f,output in outputs.items()}
        return result

    def profile_console_preimage(self,snapshot,lines):
        require(not self.has_profiles(snapshot),'Unqualified original application profile requires local recovery.')
        policy=self.route_reload_policy()
        routes,outputs=self.route_live_snapshot(policy,host=True)
        entries=self.entries(snapshot,lines)
        expected=route_snapshot_rules(snapshot,entries)
        for family in (4,6):
            require([live_route_rule(family,line) for line in routes[str(family)]]==expected[family],
                    'Original routed chain not restored.')
        return dict(reloadPolicyDigest=policy['digest'],chains=routes,
                    hostChains={f:profile_host_snapshot(int(f),output,entries,snapshot) for f,output in outputs.items()})


    def verify_route_reload_guard(self,guard):
        policy=self.route_reload_policy()
        require(isinstance(guard,dict) and policy is not None and
                guard.get('reloadPolicyDigest')==policy['digest'],
                'UFW reload configuration changed or is unqualified.')
        if 'profileCatalogSha256' in guard:
            context=self.profile_context()
            require(context is not None and context['catalogSha256']==guard['profileCatalogSha256'],
                    'Trusted application profile catalogue changed; local recovery required.')
            routes,outputs=self.route_live_snapshot(policy,host=True)
            require(not any(routes.values()),'Unexpected live routed rules in application profile transaction.')
            return dict(chains=routes,hostChains={f:profile_host_chains(int(f),output) for f,output in outputs.items()})
        if 'hostChains' in guard:
            routes,outputs=self.route_live_snapshot(policy,host=True)
            require(not any(has_live_owned_profile_entries(output) for output in outputs.values()),'Unexpected live application profile entries.')
            host={}
            for f,chains in guard['hostChains'].items():
                output=outputs[f]
                host[f]={name:[l for l in output.splitlines() if l.startswith('-A '+name+' ')] for name in chains}
                require(all(shlex.split(line,comments=False)[1] in chains for line in owned_logging_chains(int(f),output)),
                        'Unverified external jump into an owned logging chain.')
                require(all(output.splitlines().count('-N '+name)==1 for name in chains),'Owned host chain unavailable.')
            return dict(chains=routes,hostChains=host)
        return self.route_live_snapshot(policy)

    def forwarding_state(self,family,interface=None):
        require(family in (4,6),'Invalid forwarding family.')
        if interface is not None:
            require(valid_interface(interface) and interface not in ('all','default'),'Invalid forwarding interface.')
            path=pathlib.Path('/proc/sys/net')/('ipv4' if family==4 else 'ipv6')/'conf'/interface/'forwarding'
        else:path=pathlib.Path('/proc/sys/net/ipv4/ip_forward' if family==4 else '/proc/sys/net/ipv6/conf/all/forwarding')
        try:
            with path.open('rb') as f:value=f.read(8).strip()
            return True if value==b'1' else False if value==b'0' else None
        except OSError:return None

    def global_forwarding(self):
        return {f:self.forwarding_state(f) for f in (4,6)}

    def route_bindings(self,*rules):
        pairs=sorted({(r['family'],r['inputInterface'],r['outputInterface']) for r in rules if route_rule(r)})
        if not pairs:return []
        policy=self.route_reload_policy()
        require(policy is not None,'UFW reload policy unavailable or manages forwarding. Use local console.')
        for family,ingress,egress in pairs:
            require(family==4 or policy['ipv6'],'UFW IPv6 routing is disabled.')
            require(all(self.forwarding_state(family,name) is True for name in (None,ingress,egress)),
                    'Routing requires existing enabled forwarding on this family and both interfaces. WallForge does not enable forwarding.')
        return [dict(family=f,inputInterface=i,outputInterface=o,forwarding=True,reloadPolicyDigest=policy['digest']) for f,i,o in pairs]

    def verify_protocol(self,rule):
        if expanded_rule(rule):
            require(qualified_ufw_protocol(self.rule_version(),rule['protocol']),
                    'Expanded protocol not qualified for installed UFW version.')
        if profile_rule(rule):
            require(profile_binding_matches(rule,self.profile_context()),'Application profile definition, numeric selector or trusted catalogue changed.')

    @staticmethod
    def commands(operation,rule,index,append_on_replace=False):
        commands=[]
        if operation in ('update','delete'):
            commands.append(['--force','delete',str(index)])
        if operation in ('create','update','insert'):
            rule=normalized_rule(rule,set())
            if rule_direction(rule) in ('out','route'):
                require(rule['protocol'] in ('tcp','udp') and all(selector_ports(rule,side) for side in ('source','destination')),
                        'Outbound requires explicit TCP/UDP and both bounded port selectors.')
            require(selector_ports(rule,'destination') or rule['protocol'] in PORTLESS_PROTOCOLS,
                    'Broad portless TCP/UDP/any rules are protected in WallForge.')
            port=port_display(rule)
            # UFW accepts --force only for operations with an interactive prompt,
            # notably numbered deletion. Applying it to allow/insert is invalid syntax.
            cmd=['route'] if route_rule(rule) else []
            if operation=='insert' or (operation=='update' and not append_on_replace):cmd.extend(['insert',str(index)])
            if route_rule(rule):cmd.extend([rule['action'],'in','on',rule['inputInterface'],'out','on',rule['outputInterface']])
            else:
                cmd.extend([rule['action'],rule_direction(rule)])
                if rule_interface(rule) is not None:cmd.extend(['on',rule_interface(rule)])
            if profile_rule(rule):
                cmd.extend(['from',rule['source'],'to',rule['destination'],'app',rule['applicationProfile']])
                commands.append(cmd)
                return commands
            if rule.get('logMode','none')!='none':cmd.append(rule['logMode'])
            cmd.extend(['proto',rule['protocol'],'from',rule['source']])
            if selector_ports(rule,'source'):cmd.extend(['port',port_display(rule,'source')])
            cmd.extend(['to',rule['destination']])
            if selector_ports(rule,'destination'):cmd.extend(['port',port])
            if rule.get('comment') is not None:cmd.extend(['comment',rule['comment']])
            commands.append(cmd)
        return commands

    @staticmethod
    def append_replacement(operation,rule,index,before):
        # UFW's insert index must exist after deletion. If replacing the final
        # rule of that family, append to that family instead (v4 remains before v6).
        return operation=='update' and not any(line_family(line)==rule['family'] for line in before[index:])

    def replacement_tail(self,operation,rule,index,before):
        if operation!='update':return False
        entries=self.entries(self.snapshot(),before)
        require(all(e[0] in (4,6) for e in entries),'Cannot map replacement order.')
        return not any(e[0]==rule['family'] for e in entries[index:])

    def validate_syntax(self,operation,rule,index,before):
        commands=self.commands(operation,rule,index,self.replacement_tail(operation,rule,index,before))
        for command in commands:
            output=run_fixed('/usr/sbin/ufw',['--dry-run',*command])
            if expanded_rule(rule) and command[0]!='--force':
                # Update's dry-run deletion is non-persistent; an insertion
                # of a changed action may be suppressed while its old selector
                # still exists. Compile the exact replacement in append mode
                # only for preview shape; apply separately verifies real position.
                if operation=='update' and not dry_run_matches(output,rule):
                    create=self.commands('create',rule,None)[0]
                    output=run_fixed('/usr/sbin/ufw',['--dry-run',*create])
                require(dry_run_matches(output,rule),'Expanded UFW dry-run could not verify the exact generated selector.')

    def apply(self, operation, rule, index,before):
        # VRRP is the one version-specific protocol. Refuse before the first
        # command (including delete on replacement), and recheck at mutation.
        if rule is not None and rule['protocol']=='vrrp':self.verify_protocol(rule)
        for command in self.commands(operation,rule,index,self.replacement_tail(operation,rule,index,before)):
            if expanded_rule(rule) and command[0]!='--force':
                if profile_rule(rule):self.verify_protocol(rule)
                output=run_fixed('/usr/sbin/ufw',['--dry-run',*command])
                require(dry_run_matches(output,rule),'Expanded UFW dry-run selector changed before apply.')
                if profile_rule(rule) or rule['protocol']=='vrrp':self.verify_protocol(rule)
            run_fixed('/usr/sbin/ufw',command)
            if rule is not None and (annotated_rule(rule) or profile_rule(rule) or scoped_rule(rule) or 'sourcePorts' in rule) and command[0]!='--force':
                self.verify_live_selector(rule)

    def verify_live_selector(self,rule):
        """For extended port sets, verify the exact effective kernel match.
        The input is normalized numeric data, never raw firewall output.
        -C is a fixed read-only match check; failure triggers existing recovery.
        """
        binary='/usr/sbin/iptables' if rule['family']==4 else '/usr/sbin/ip6tables'
        for body in expected_rule_bodies(rule,port_display(rule),rule['destination'],rule['source']):
            run_fixed(binary,['-C',*body[1:]],timeout=5)

    def restore_files(self,snapshot):
        keys(snapshot, FILES)
        for name in FILES:
            record=snapshot[name]
            keys(record,('data','mode','gid'))
            data=base64.b64decode(record['data'],validate=True)
            mode,gid=record['mode'],record['gid']
            require(len(data)<=MAX_FILE and type(mode) is int and 0<=mode<=0o777 and not mode&0o022 and type(gid) is int and gid>=0,'Invalid rollback snapshot.')
            write_atomic(self.path/name,data,mode,gid)
        require(self.snapshot()==snapshot,'Restored rule files differ from original snapshot.')

    def reload_restored(self,snapshot,guard=None,after_guard=None):
        # Guarded callers have already restored durable preimages. Verify the
        # stock and live reload preconditions again immediately before invoking
        # UFW; no sysctl/default-policy write is issued directly by WallForge.
        if guard is None:self.require_no_live_routed_rules()
        else:
            current=self.verify_route_reload_guard(guard)
            # If Apply completed, do not overwrite an external live route
            # change outside either exact observed image. Permit a retry after
            # a successful prior reload whose durable journal was retained.
            if 'hostChains' in guard:
                before_image={k:guard[k] for k in ('chains','hostChains')}
                if after_guard is None:
                    require(current==before_image,'Unverified partial annotated or application-profile live mutation; local recovery required.')
                else:
                    require(after_guard.get('reloadPolicyDigest')==guard['reloadPolicyDigest'] and
                            after_guard.get('profileCatalogSha256')==guard.get('profileCatalogSha256') and
                            current in (before_image,{k:after_guard[k] for k in ('chains','hostChains')}),
                            'Live annotated or application-profile chain changed after Apply; local recovery required.')
            elif after_guard is not None:
                require(after_guard.get('reloadPolicyDigest')==guard['reloadPolicyDigest'] and
                        current in (({k:guard[k] for k in ('chains','hostChains')},{k:after_guard[k] for k in ('chains','hostChains')}) if 'hostChains' in guard else (guard['chains'],after_guard['chains'])),
                        'Live routed chain changed after Apply; local recovery required.')
        run_fixed('/usr/sbin/ufw', ['reload'])
        require(self.snapshot() == snapshot, 'Restored rule files differ from original snapshot.')
        self.status()
        if guard is None:self.require_no_live_routed_rules()

    def restore(self, snapshot):
        # Files are individually atomic and the journal remains until BOTH and the live reload verify.
        self.restore_files(snapshot)
        self.reload_restored(snapshot)


LAB_MARKER = pathlib.Path('/etc/wallforge/docker-writable-lab')


def require_docker_lab_marker():
    """Root-owned marker created only by the trusted host launcher after Docker inspection."""
    require(pathlib.Path('/.dockerenv').exists(), 'Not a Docker lab.')
    parent, marker = LAB_MARKER.parent.lstat(), LAB_MARKER.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022,
            'Untrusted Docker lab attestation directory.')
    require(stat.S_ISREG(marker.st_mode) and marker.st_uid == 0 and stat.S_IMODE(marker.st_mode) == 0o444
            and marker.st_size <= 256, 'Untrusted Docker lab attestation.')
    require(LAB_MARKER.read_text() == f'wallforge-docker-writable-v1 {os.uname().nodename}\n',
            'Docker lab attestation does not match container.')


def docker_boot_id():
    # The kernel boot ID is shared by containers and unchanged by docker restart.
    # A new PID1 start time and the agent's own network namespace identify the container boot.
    # All three hardened units share the attested private Docker network; reading PID1's
    # namespace link requires ptrace permission in some containers. Never grant that capability.
    stat_fields = pathlib.Path('/proc/1/stat').read_text().rsplit(')', 1)[1].split()
    return f"{boot_id()}:{stat_fields[19]}:{os.stat('/proc/self/ns/net').st_ino}"


class DockerLabBackend(Backend):
    def protected_ports(self,read_only=False):
        return super().protected_ports(read_only=read_only) | {5444}

    def toggle(self, target):
        if target == 'active':
            rules = run_fixed('/usr/sbin/ufw', ['show', 'added'])
            require('ufw allow 5443/tcp' in rules.splitlines(),
                    'Docker management allow rule missing; recover via local Docker console.')
        super().toggle(target)



def fingerprint(snapshot, lines):
    return hashlib.sha256(json.dumps([snapshot,lines],sort_keys=True,separators=(',',':')).encode()).hexdigest()


def boot_id():
    return pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def audit(action, actor, change_id, **detail):
    print(json.dumps({'when':time.time(),'event':action,'actor':actor,'changeId':change_id,**detail},sort_keys=True), flush=True)


def persist_audit(state, record):
    """Append root-owned bounded JSONL; retain one previous segment. Caller owns state lock."""
    path=state/'audit.ndjson';previous=state/'audit.previous.ndjson'
    data=json.dumps(record,separators=(',',':'),sort_keys=True).encode()+b'\n'
    require(len(data)<MAX_AUDIT_BYTES,'Audit event too large.')
    if path.exists():
        info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600,'Untrusted audit file.')
        if info.st_size+len(data)+1>MAX_AUDIT_BYTES:
            os.replace(path,previous)
            fd=os.open(state,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
    fd=os.open(path,os.O_RDWR|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600,'Untrusted audit file.')
        # A power loss can interrupt a record; isolate a partial final line from the next record.
        if info.st_size and os.pread(fd,1,info.st_size-1)!=b'\n':data=b'\n'+data
        while data:
            count=os.write(fd,data)
            require(count>0,'Audit append failed.')
            data=data[count:]
        os.fsync(fd)
    finally:os.close(fd)
    fd=os.open(state,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def audit_history(state):
    entries=[]
    for path in (state/'audit.previous.ndjson',state/'audit.ndjson'):
        if not path.exists():continue
        info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=MAX_AUDIT_BYTES,'Untrusted audit history.')
        for line in path.read_bytes().splitlines()[-100:]:
            try:
                item=strict_json(line)
                entries.append({'whenUtc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(item['when'])),
                                'event':item['event'],'actor':item['actor'],'changeId':item['changeId']})
            except (Rejected,ValueError,TypeError,KeyError,OverflowError,OSError):
                continue  # Preserve truncated local evidence; do not expose invalid content.
    return {'events':entries[-100:][::-1]}


def package_utc(value=None):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(time.time() if value is None else value))


def package_query(payload):
    data=json.dumps(payload,separators=(',',':')).encode()
    require(len(data)<=MAX_MESSAGE,'Package query too large.')
    proc=subprocess.run(['/usr/bin/python3','-I',str(APT_HELPER),'--query'],input=data,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35,check=False,
                        env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
    require(proc.returncode==0 and len(proc.stdout)<=400000,'Local APT planner unavailable; inspect system journal.')
    response=strict_json(proc.stdout)
    require(isinstance(response,dict) and type(response.get('ok')) is bool,'Invalid APT planner response.')
    if not response['ok']:
        require(isinstance(response.get('error'),str) and len(response['error'])<=500,'Local APT planner unavailable.')
        raise Rejected(response['error'])
    return response['data']


def package_jobs_dir(agent,create=False):
    path=agent.state/'package-jobs'
    if create:path.mkdir(mode=0o700,exist_ok=True)
    if path.exists() or path.is_symlink():
        info=path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700,
                'Untrusted package job directory.')
    return path


def read_package_job(agent,job_id):
    require(isinstance(job_id,str) and PACKAGE_ID.fullmatch(job_id),'Invalid package job ID.')
    path=package_jobs_dir(agent)/f'{job_id}.json'
    if not path.exists():return None
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=PACKAGE_JOB_MAX,
            'Untrusted package job record.')
    job=strict_json(path.read_bytes())
    require(isinstance(job,dict) and job.get('jobId')==job_id,'Invalid package job record.')
    return job


def save_package_job(agent,job):
    path=package_jobs_dir(agent,create=True)/f"{job['jobId']}.json"
    data=json.dumps(job,separators=(',',':'),sort_keys=True).encode()
    require(len(data)<=PACKAGE_JOB_MAX,'Package job record exceeds limit.')
    write_atomic(path,data)


def package_active_id(agent):
    path=agent.state/'package-active.json'
    if not path.exists():return None
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=256,
            'Untrusted active package operation record.')
    record=strict_json(path.read_bytes())
    keys(record,('jobId',))
    require(isinstance(record['jobId'],str) and PACKAGE_ID.fullmatch(record['jobId']),'Invalid active package operation record.')
    return record['jobId']


def clear_package_active(agent,job_id):
    if package_active_id(agent)==job_id:
        (agent.state/'package-active.json').unlink()
        fd=os.open(agent.state,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)


def reconcile_package_active(agent):
    job_id=package_active_id(agent)
    if job_id is None:return False
    job=read_package_job(agent,job_id)
    require(job is not None,'Active package operation requires local recovery.')
    if job['state'] not in ('queued','running'):
        clear_package_active(agent,job_id);return False
    # A queued or running job reserves the host against firewall/lifecycle/legacy package
    # mutations. Once its worker is conclusively gone, report interruption; never retry it.
    if job['boot']==agent.boot():
        state=run_fixed('/usr/bin/systemctl',['show',f'wallforge-package@{job_id}.service','--property=ActiveState','--value'],timeout=3).strip()
        if state in ('active','activating','deactivating','reloading'):return True
        if job['state']=='queued' and agent.wall()-job['queuedEpoch']<30:return True
    job.update(state='interrupted',finishedAtUtc=package_utc(),error='Package worker interrupted. Inspect local APT/dpkg state before another operation.')
    save_package_job(agent,job)
    agent.record('package-transaction-interrupted',job['actor'],job_id,required=False)
    clear_package_active(agent,job_id)
    return False


def public_package_job(job):
    if job is None:return dict(jobId=None,state='none',changes=[],startedAtUtc=None,finishedAtUtc=None,error=None)
    return {key:job.get(key) for key in ('jobId','state','changes','startedAtUtc','finishedAtUtc','error')}


def package_job_records(agent):
    path=package_jobs_dir(agent)
    if not path.exists():return []
    files=[p for p in path.iterdir() if p.name.endswith('.json')]
    require(len(files)<=PACKAGE_JOB_LIMIT+1,'Package job history exceeds safe limit; inspect locally.')
    return [read_package_job(agent,p.stem) for p in files]


def prune_package_jobs(agent):
    records=sorted(package_job_records(agent),key=lambda j:j['queuedEpoch'])
    while len(records)>=PACKAGE_JOB_LIMIT:
        old=next((x for x in records if x['state'] not in ('queued','running')),None)
        require(old is not None,'Package job retention limit reached.')
        (package_jobs_dir(agent)/f"{old['jobId']}.json").unlink()
        records.remove(old)


def legacy_package_busy():
    for name in INSTALLABLE:
        state=run_fixed('/usr/bin/systemctl',['show',f'wallforge-install@{name}.service','--property=ActiveState','--value'],timeout=3).strip()
        if state in ('active','activating','deactivating','reloading'):return True
    return False


def run_package_job(agent,job_id):
    """Fixed root systemd worker; uses the same legacy package lock and APT/dpkg system lock."""
    require(isinstance(job_id,str) and PACKAGE_ID.fullmatch(job_id),'Invalid package worker job ID.')
    handle=None;job=None;start=False
    try:
        with agent.lock():
            job=read_package_job(agent,job_id)
            require(job is not None and job['state']=='queued' and package_active_id(agent)==job_id,'Package job is not queued.')
            require(job['boot']==agent.boot(),'Package job belongs to previous boot.')
            require(not agent.pending(),'A firewall changeset is pending.')
            authorize_actor(job['actor'])
            handle=(agent.state/'package.lock').open('a+b')
            try:fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise Rejected('Another package operation holds the lock.')
            require(job['expiresEpoch']>agent.wall(),'Package plan expired before execution; preview again.')
            job.update(state='running',startedAtUtc=package_utc())
            save_package_job(agent,job)
            agent.record('package-transaction-started',job['actor'],job_id,operation=job['request']['operation'],count=len(job['changes']))
            start=True
        spec=importlib.util.spec_from_file_location('wallforge_apt_transactions',APT_HELPER)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        try:
            job['changes']=module.apply_verified(job)
            job.update(state='succeeded',error=None)
        except Exception as exc:
            # Debian packages may already have run partial scripts. Do not claim rollback.
            try:job['changes']=module.verify_versions(job['changes'])
            except Exception:pass
            description=str(exc) if isinstance(exc,module.PlanRejected) else 'APT transaction failed or was interrupted.'
            job.update(state='failed',error=description[:500]+' Inspect local APT/dpkg state; no automatic rollback.')
    except Exception as exc:
        if job is not None and job['state'] in ('queued','running'):
            job.update(state='failed',error=str(exc)[:500] if isinstance(exc,Rejected) else 'Package worker failed; inspect local journal.')
    finally:
        if job is not None and job['state'] in ('succeeded','failed'):
            with agent.lock():
                job['finishedAtUtc']=package_utc()
                save_package_job(agent,job)
                agent.record('package-transaction-'+job['state'],job['actor'],job_id,required=False,
                             operation=job['request']['operation'],count=len(job['changes']),started=start)
                clear_package_active(agent,job_id)
        if handle is not None:handle.close()
    return bool(job and job['state']=='succeeded')


class SafeApply:
    def __init__(self, backend, state=STATE, clock=time.monotonic, wall=time.time, boot=boot_id):
        self.backend, self.state, self.clock, self.wall, self.boot = backend, state, clock, wall, boot
        self.journal = state/'pending.json'
        self.disabled_path = state/'disabled-rules.json'
        self.plans = {}
        self.package_plans = {}
        self.d1_next_read = float('-inf')
        self.p5a_next_read = float('-inf')

    def record(self,action,actor,change_id,required=True,**detail):
        record={'when':self.wall(),'event':action,'actor':actor,'changeId':change_id,**detail}
        try:persist_audit(self.state,record)
        except (OSError,Rejected):
            audit('audit-persist-failed',actor,change_id,failedEvent=action)
            if required:raise Rejected('Persistent audit storage unavailable; refusing mutation.')
        print(json.dumps(record,sort_keys=True),flush=True)

    @contextlib.contextmanager
    def lock(self):
        with (self.state/'lock').open('a+b') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def package_busy(self):
        if reconcile_package_active(self):return True
        with (self.state/'package.lock').open('a+b') as handle:
            try: fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: return True
            return False

    def pending(self):
        if not self.journal.exists():
            return None
        require(self.journal.stat().st_size <= 6*MAX_FILE, 'Rollback journal requires local recovery.')
        return strict_json(self.journal.read_bytes())

    def save(self, pending):
        write_atomic(self.journal, json.dumps(pending,separators=(',',':')).encode())

    def clear(self):
        self.journal.unlink()
        fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def disabled_preimage(self):
        try:
            fd=os.open(self.disabled_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError:return None
        except OSError as exc:raise Rejected('Disabled-rule state unavailable; inspect local console.') from exc
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid()
                    and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=MAX_DISABLED_FILE,
                    'Untrusted disabled-rule state; inspect local console.')
            data=stream.read(MAX_DISABLED_FILE+1)
        require(len(data)<=MAX_DISABLED_FILE,'Disabled-rule state exceeds limit.')
        return base64.b64encode(data).decode('ascii')

    def restore_disabled(self,preimage):
        if preimage is None:
            self.disabled_path.unlink(missing_ok=True)
            fd=os.open(self.state,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        else:
            data=base64.b64decode(preimage,validate=True)
            require(len(data)<=MAX_DISABLED_FILE,'Invalid disabled-rule preimage.')
            write_atomic(self.disabled_path,data)
        require(self.disabled_preimage()==preimage,'Disabled-rule preimage differs.')

    @staticmethod
    def state_fingerprint(snapshot,lines,raw):
        active=fingerprint(snapshot,lines)
        return fingerprint(active,[raw]) if raw is not None else active

    def logical_rows(self,snapshot,lines,entries,raw):
        records=[]
        if raw is not None:
            data=strict_json(base64.b64decode(raw,validate=True))
            keys(data,('version','activeFingerprint','disabled'))
            require(type(data['version']) is int and data['version']==1 and
                    data['activeFingerprint']==fingerprint(snapshot,lines),
                    'Disabled-rule state conflicts with current UFW configuration. Use local console; no automatic reinsertion.')
            require(isinstance(data['disabled'],list) and 1<=len(data['disabled'])<=MAX_RULES,
                    'Invalid disabled-rule state.')
            seen=set()
            for item in data['disabled']:
                keys(item,('id','position','rule'))
                require(isinstance(item['id'],str) and re.fullmatch('[0-9a-f]{48}',item['id']) and item['id'] not in seen,
                        'Invalid disabled-rule identity.')
                seen.add(item['id'])
                require(type(item['position']) is int and 1<=item['position']<=MAX_RULES and
                        normalized_rule(item['rule'],set())==item['rule'],'Invalid disabled-rule record.')
                records.append(item)
        require(len(lines)+len(records)<=MAX_RULES,'Maximum supported desired rules reached.')
        require(all(e[0] in (4,6) for e in entries),'Cannot map numbered rules to UFW configuration. Use local console.')
        logical=[dict(family=e[0],rule=e[1],index=i,entry=e,enabled=True) for i,e in enumerate(entries,1)]
        last=0
        for item in sorted(records,key=lambda r:r['position']):
            pos=item['position']
            require(last<pos<=len(logical)+1,'Invalid disabled-rule ordering.')
            last=pos
            logical.insert(pos-1,dict(family=item['rule']['family'],rule=item['rule'],index=None,id=item['id'],enabled=False))
        require([r['family'] for r in logical]==sorted(r['family'] for r in logical),
                'Disabled-rule family order conflicts with current UFW configuration.')
        return logical

    @staticmethod
    def disabled_records(logical):
        return [dict(id=r['id'],position=i,rule=r['rule']) for i,r in enumerate(logical,1) if not r['enabled']]

    def save_disabled(self,snapshot,lines,records):
        if not records:
            self.restore_disabled(None);return
        payload=json.dumps(dict(version=1,activeFingerprint=fingerprint(snapshot,lines),disabled=records),
                           sort_keys=True,separators=(',',':')).encode()
        require(len(payload)<=MAX_DISABLED_FILE,'Disabled-rule state exceeds limit.')
        write_atomic(self.disabled_path,payload)
        require(self.disabled_preimage()==base64.b64encode(payload).decode('ascii'),'Disabled-rule state write differs.')

    def inventory_for(self,snapshot,lines,entries,protected,raw):
        data=structured_rows(snapshot,lines,protected,entries)
        version=self.backend.rule_version()
        interfaces=self.backend.rule_interfaces();forwarding=self.backend.global_forwarding();reload_policy=self.backend.route_reload_policy()
        eligible={f:{n:i for n,i in (interfaces or {}).items() if n not in ('all','default') and
                      self.backend.forwarding_state(f,n) is True} if forwarding.get(f) is True else {} for f in (4,6)}
        has_routes=self.backend.has_routed_rules(snapshot);annotations=self.backend.has_annotations(snapshot);has_profiles=self.backend.has_profiles(snapshot)
        live_qualified=False;annotation_qualified=False;profile_qualified=False;profile_context=None
        if qualified_ufw_version(version) and reload_policy is not None:
            if not has_profiles:
                try:annotation_qualified=self.reload_guard(snapshot,lines,True)['reloadPolicyDigest']==reload_policy['digest']
                except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):pass
            if not annotations and not has_routes:
                try:profile_context=self.backend.profile_context()
                except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):pass
                if profile_context is not None and profile_context['profiles']:
                    try:
                        proof=self.reload_guard(snapshot,lines,profile=True)
                        profile_qualified=proof['reloadPolicyDigest']==reload_policy['digest'] and proof['profileCatalogSha256']==profile_context['catalogSha256']
                    except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):pass
            if not has_profiles and (has_routes or any(len(v)>=2 for v in eligible.values())):
                live_qualified=annotation_qualified
                if not live_qualified and not annotations:
                    try:live_qualified=self.reload_guard(snapshot,lines)['reloadPolicyDigest']==reload_policy['digest']
                    except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):pass
        data['ruleCapabilities']=rule_capabilities(version,interfaces,forwarding,reload_policy,eligible,live_qualified)
        data['ruleCapabilities']['annotationSelectors']=dict(available=annotation_qualified,logModes=list(ANNOTATION_MODES),commentMaxUtf8Bytes=COMMENT_MAX_BYTES,protocols=['tcp','udp'],directions=['in','out'],rateLimitPerMinute=3,rateLimitBurst=10,commentMetadataOnly=True)
        data['ruleCapabilities']['applicationProfileSelectors']=dict(available=profile_qualified,
            catalogSha256=profile_context['catalogSha256'] if profile_context is not None else None,
            directions=['in'],protocols=['tcp','udp'],singleDestinationPort=True,requiresExplicitNetworks=True,
            requiresDefinitionDigest=True,requiresSourceDigest=True,profileDefinitionWrites=False)
        data['snapshot']=self.state_fingerprint(snapshot,lines,raw)
        # Named profiles can collapse tuple count. Preserve explicit read-only
        # inventory, but not toggle controls, when no existing state depends on mapping.
        if raw is None and any(e[0] not in (4,6) for e in entries):
            return data
        logical=self.logical_rows(snapshot,lines,entries,raw)
        # Bind row inventory snapshot to relevant named links without changing
        # the historical durable desired-file fingerprint or unrelated links.
        names=sorted({name for item in logical for name in rule_link_names(item['rule'])})
        route_pairs=sorted({(r['family'],r['inputInterface'],r['outputInterface']) for item in logical
                            if route_rule(r:=item['rule'])})
        route_readiness={(family,ingress,egress):live_qualified and reload_policy is not None and forwarding.get(family) is True and
                         all(name in eligible.get(family,{}) for name in (ingress,egress)) for family,ingress,egress in route_pairs}
        profile_rows=has_profiles or any(profile_rule(item['rule']) for item in logical)
        if profile_rows:
            data['snapshot']=hashlib.sha256(json.dumps([data['snapshot'],profile_context['catalogSha256'] if profile_context else None,profile_qualified],
                sort_keys=True,separators=(',',':')).encode()).hexdigest()
        if names:
            relevant={name:(interfaces or {}).get(name) for name in names}
            snapshot_parts=[data['snapshot'],relevant]
            if route_pairs:snapshot_parts.append([reload_policy,[[*pair,route_readiness[pair]] for pair in route_pairs]])
            data['snapshot']=hashlib.sha256(json.dumps(snapshot_parts,
                sort_keys=True,separators=(',',':')).encode()).hexdigest()
        rows=[]
        for pos,item in enumerate(logical,1):
            if item['enabled']:
                row=data['rules'][item['index']-1]
                row['identity']=hashlib.sha256((data['snapshot']+row['identity']).encode()).hexdigest()
            else:
                r=item['rule'];p=affects_protected(r,protected)
                port=port_display(r)
                row=dict(position=None,identity=hashlib.sha256((data['snapshot']+item['id']).encode()).hexdigest(),
                    family='ipv4' if r['family']==4 else 'ipv6',action=r['action'],protocol=r['protocol'],direction=rule_direction(r),interface=rule_interface(r),
                    inputInterface=r['inputInterface'] if route_rule(r) else None,outputInterface=r['outputInterface'] if route_rule(r) else None,
                    source=r['source'],destination=r['destination'],sourcePort=port_display(r,'source'),destinationPort=port,
                    enabled=False,manageable=True,protected=p,rule=r,
                    reason='Management/SSH ports are protected.' if p else None,raw=None)
            if row['rule'] is not None and rule_direction(row['rule']) in ('out','route') and row['protected']:
                row['reason']='Outbound/routed scope requires both bounded TCP/UDP selectors excluding management/SSH ports.'
            if expanded_rule(row['rule']) and not qualified_ufw_protocol(version,row['rule']['protocol']):
                row.update(manageable=False,reason='Expanded protocol not qualified for installed UFW version.')
            if any(name not in (interfaces or {}) for name in rule_link_names(row['rule'])):
                row.update(manageable=False,reason='Specific interface unavailable. Use local console.')
            if route_rule(row['rule']):
                r=row['rule']
                if not route_readiness[r['family'],r['inputInterface'],r['outputInterface']]:
                    row.update(manageable=False,reason='Existing forwarding or qualified live UFW reload policy unavailable. Use local console.')
            if (annotations or annotated_rule(row['rule'])) and not annotation_qualified:
                row.update(manageable=False,reason='Annotated host reload preimage unqualified. Use local console.')
            if profile_rule(row['rule']) and not (profile_qualified and profile_binding_matches(row['rule'],profile_context)):
                row.update(manageable=False,reason='Application profile definition or live preimage unqualified. Use local console.')
            if has_profiles and (not profile_qualified or annotated_rule(row['rule']) or route_rule(row['rule'])):
                row.update(manageable=False,reason='Native application profile preimage unqualified or mixed rules unsupported. Use local console.')
            if has_routes and not live_qualified and not (annotations and annotation_qualified):
                row.update(manageable=False,reason='Routed rules present but live reload preimage is unqualified. Use local console.')
            row['logicalPosition']=pos
            rows.append(row)
        data.update(rules=rows,toggleSupported=True)
        return data

    def mark_unqualified_annotation_drift(self,pending):
        if pending.get('unexpectedAnnotationDrift'):return True
        guard=pending.get('routeGuard')
        if isinstance(guard,dict) and 'hostChains' in guard and 'profileCatalogSha256' not in guard:return False
        try:changed=self.backend.has_annotations(self.backend.snapshot()) or self.backend.has_live_annotations()
        except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):changed=True
        if changed:
            pending['unexpectedAnnotationDrift']=True
            self.save(pending)
        return changed

    def mark_profile_recovery_only(self,pending):
        if pending.get('unexpectedProfileDrift'):return True
        guard=pending.get('routeGuard')
        if isinstance(guard,dict) and 'profileCatalogSha256' in guard:
            if not pending.get('profileRecoveryOnly'):
                pending['profileRecoveryOnly']=True
                self.save(pending)
            try:unexpected=self.backend.has_routed_rules(self.backend.snapshot()) or self.backend.has_live_forward()
            except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):unexpected=True
        else:
            try:unexpected=self.backend.has_profiles(self.backend.snapshot()) or self.backend.has_live_profiles()
            except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError):unexpected=True
        if unexpected:
            pending['unexpectedProfileDrift']=True
            pending['profileRecoveryOnly']=True
            self.save(pending)
        return unexpected

    def mark_unqualified_owned_drift(self,pending):
        annotation=self.mark_unqualified_annotation_drift(pending)
        profile=self.mark_profile_recovery_only(pending)
        return annotation or profile

    def recover_unqualified_owned_drift(self,pending):
        """Never reload an unqualified mixed/opaque live image. Restore the
        durable preimage and require either the original bound exact image
        or canonical durable-rule-derived ordered owned-chain console proof."""
        try:
            if pending.get('kind')=='toggle':
                self.backend.restore_toggle_files(pending['snapshot'])
                require(self.backend.state()==pending['before'][0] and self.backend.toggle_snapshot()==pending['snapshot'],
                        'Global preimage is not restored.')
                if pending['before'][0]=='active':
                    snapshot=self.backend.snapshot();lines=self.backend.status()
                    if pending.get('unexpectedProfileDrift'):self.backend.profile_console_preimage(snapshot,lines)
                    else:self.reload_guard(snapshot,lines,True)
                else:self.backend.require_inactive_owned_chains_empty()
            else:
                self.backend.restore_files(pending['snapshot'])
                if 'disabledBefore' in pending:self.restore_disabled(pending['disabledBefore'])
                require(self.backend.status()==pending['before'],'Original numbered rules not restored.')
                old=pending.get('routeGuard')
                if isinstance(old,dict) and 'hostChains' in old:
                    proved=self.reload_guard_for(pending['snapshot'],pending['before'],old)
                    require(proved==old,'Original exact live host preimage not restored.')
                elif pending.get('unexpectedProfileDrift'):
                    proved=self.backend.profile_console_preimage(pending['snapshot'],pending['before'])
                else:proved=self.reload_guard(pending['snapshot'],pending['before'],True)
                old=pending.get('routeGuard')
                if old is not None:
                    require(proved['reloadPolicyDigest']==old['reloadPolicyDigest'] and proved['chains']==old['chains'],
                            'Original routed reload preimage not restored.')
        except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
            detail='application profile' if pending.get('unexpectedProfileDrift') else 'annotation'
            raise Rejected('Unexpected '+detail+' drift: durable preimage restored, no live reload attempted. Use local console; journal retained until exact live preimage returns.') from exc

    def recover(self, force=False):
        pending = self.pending()
        if pending and (force or pending['boot'] != self.boot() or pending['deadline'] <= self.clock()):
            try:
                if self.mark_unqualified_owned_drift(pending):
                    self.recover_unqualified_owned_drift(pending)
                elif pending.get('kind')=='toggle':
                    try:self.backend.require_no_live_routed_rules()
                    except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
                        self.backend.restore_toggle_files(pending['snapshot'])
                        raise Rejected('Global recovery restored durable files but live rollback unverified. Use local console; journal retained.') from exc
                    try:
                        self.backend.restore_toggle(pending['snapshot'],pending['before'][0])
                        self.backend.require_no_live_routed_rules()
                    except LiveRouteUnverified as exc:
                        self.backend.restore_toggle_files(pending['snapshot'])
                        raise Rejected('Global recovery restored durable files but live rollback unverified. Use local console; journal retained.') from exc
                else:
                    guard=pending.get('routeGuard')
                    guarded=guard is not None or bool(pending.get('routeBindings')) or self.backend.has_routed_rules(pending['snapshot']) or self.backend.has_annotations(pending['snapshot']) or self.backend.has_profiles(pending['snapshot'])
                    if guarded:
                        # Even a host-only edit can require reloading an existing
                        # routed preimage. Restore both durable portions first;
                        # never execute changed/unqualified live reload settings.
                        # Legacy routed journals without this new proof also
                        # require local recovery rather than fabricating one.
                        self.backend.restore_files(pending['snapshot'])
                        if 'disabledBefore' in pending:self.restore_disabled(pending['disabledBefore'])
                        try:
                            require(guard is not None,'No qualified live routed preimage in journal.')
                            self.backend.reload_restored(pending['snapshot'],guard,pending.get('routeAfter'))
                            require(self.backend.status()==pending['before'] and
                                    self.reload_guard_for(pending['snapshot'],pending['before'],guard)==guard,
                                    'Restored live routed chain differs from original preimage.')
                        except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
                            raise Rejected('Routed recovery restored durable files but live rollback unverified. Use local console; journal retained.') from exc
                    else:
                        # Ordinary host edits still must not erase a direct,
                        # live-only user-forward rule that appeared during the
                        # pending window. Restore durable files and desired
                        # state first, then prove no live route before reload.
                        try:self.backend.require_no_live_routed_rules()
                        except (Rejected,OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
                            self.backend.restore_files(pending['snapshot'])
                            if 'disabledBefore' in pending:self.restore_disabled(pending['disabledBefore'])
                            raise Rejected('Recovery restored durable files but live rollback unverified. Use local console; journal retained.') from exc
                        # Preserve the historical dual-restore order: physical
                        # rollback remains attempted even if desired-state
                        # restoration later fails. A live-only route race at
                        # the pre-reload check instead takes the durable-only path.
                        try:self.backend.restore(pending['snapshot'])
                        except LiveRouteUnverified as exc:
                            self.backend.restore_files(pending['snapshot'])
                            if 'disabledBefore' in pending:self.restore_disabled(pending['disabledBefore'])
                            raise Rejected('Recovery restored durable files but live rollback unverified. Use local console; journal retained.') from exc
                        require(self.backend.status()==pending['before'], 'Rollback rule inventory differs from original.')
                        if 'disabledBefore' in pending:self.restore_disabled(pending['disabledBefore'])
                        try:self.backend.require_no_live_routed_rules()
                        except LiveRouteUnverified as exc:
                            raise Rejected('Recovery restored durable files but live rollback unverified. Use local console; journal retained.') from exc
            except Exception:
                self.record('rollback-failed',pending['actor'],pending['changeId'],required=False)
                raise
            self.record('rolled-back',pending['actor'],pending['changeId'],required=False,before=pending['before'])
            self.clear()
            return True
        return False

    def reload_guard(self,snapshot,lines,annotated=False,profile=False):
        require(not (annotated and profile),'Mixed annotation and application profile reload is unsupported.')
        if profile:return self.backend.route_guard(snapshot,lines,profile=True)
        return self.backend.route_guard(snapshot,lines,host=True) if annotated else self.backend.route_guard(snapshot,lines)

    def reload_guard_for(self,snapshot,lines,guard):
        return self.reload_guard(snapshot,lines,'hostChains' in guard and 'profileCatalogSha256' not in guard,profile='profileCatalogSha256' in guard)

    def rule_inventory(self):
        snapshot=self.backend.snapshot()
        lines=self.backend.status()
        protected=self.backend.protected_ports()
        raw=self.disabled_preimage()
        entries=self.backend.entries(snapshot,lines)
        result=self.inventory_for(snapshot,lines,entries,protected,raw)
        require(self.backend.snapshot()==snapshot and self.backend.status()==lines and self.disabled_preimage()==raw,
                'Firewall changed during inventory. Refresh rules.')
        return result

    def preview(self, actor, request):
        require(isinstance(request,dict),'Invalid request fields.')
        row_ops=('update','delete','rule-disable','rule-enable','rule-discard')
        expected=('operation','index','rule','snapshot','identity') if request.get('operation') in row_ops else ('operation','index','rule')
        keys(request,expected)
        operation,index,input_rule=request['operation'],request['index'],request['rule']
        require(operation in ('create','enable','disable',*row_ops),'Unsupported operation.')
        if operation in ('enable','disable'):
            require(index is None and input_rule is None,'State change accepts no rule or index.')
            return self.preview_toggle(actor,operation)
        require(not self.pending(),'A firewall changeset is already pending.')
        lines=self.backend.status();snapshot=self.backend.snapshot();protected=self.backend.protected_ports()
        raw=self.disabled_preimage();entries=self.backend.entries(snapshot,lines)
        logical=self.logical_rows(snapshot,lines,entries,raw)
        inventory=self.inventory_for(snapshot,lines,entries,protected,raw)
        selected=None;pos=None;rule=None;backend_op=operation;backend_index=index
        if operation=='create':
            require(index is None and len(logical)<MAX_RULES,'Invalid create index or maximum supported rules reached.')
            rule=normalized_rule(input_rule,protected)
            pos=next((i for i,r in enumerate(logical) if r['family']>rule['family']),len(logical))
            logical.insert(pos,dict(family=rule['family'],rule=rule,index=None,enabled=True))
        else:
            require(request['snapshot']==inventory['snapshot'],'Firewall rule changed since inventory. Refresh rules and preview again.')
            matches=[(i,r) for i,r in enumerate(inventory['rules']) if r['identity']==request['identity']]
            require(len(matches)==1,'Firewall rule identity is stale. Refresh rules.')
            pos,row=matches[0];selected=logical[pos]
            require(row['manageable'] and not row['protected'],'Rule is unsupported or protected.')
            require(index==row['position'] and ((type(index) is int) if row['enabled'] else index is None),'Invalid rule index.')
            normalized_rule(selected['rule'],protected)
            self.backend.verify_protocol(selected['rule'])
            if operation=='update':
                require(selected['enabled'],'Enable rule before editing it.')
                if annotated_rule(selected['rule']):
                    require(isinstance(input_rule,dict) and {'logMode','comment'}<=input_rule.keys(),
                            'Updating an annotated rule requires explicit logging and comment fields; update the client.')
                if profile_rule(selected['rule']):
                    require(isinstance(input_rule,dict) and all(k in input_rule for k in PROFILE_RULE_FIELDS),
                            'Updating a native application profile rule requires explicit typed profile identity; delete/create to convert.')
                rule=normalized_rule(input_rule,protected)
                require(rule['family']==selected['family'] and rule!=selected['rule'],'Changing address family requires separate delete and create; replacement must differ.')
                logical[pos]=dict(selected,rule=rule)
            elif operation=='delete':
                require(selected['enabled'] and input_rule is None,'Delete requires an active rule and no replacement.')
                logical.pop(pos)
            elif operation=='rule-disable':
                require(selected['enabled'] and input_rule is None,'Disable requires an active rule and no replacement.')
                logical[pos]=dict(family=selected['family'],rule=selected['rule'],index=None,id=secrets.token_hex(24),enabled=False)
                backend_op='delete'
            elif operation=='rule-enable':
                require(not selected['enabled'] and input_rule is None,'Enable requires a disabled rule and no replacement.')
                rule=selected['rule']
                backend_index=sum(1 for r in logical[:pos] if r['enabled'])+1
                backend_op='insert' if any(r['enabled'] and r['family']==selected['family'] for r in logical[pos+1:]) else 'create'
                if backend_op=='create':backend_index=None
                logical[pos]=dict(selected,enabled=True)
            else:
                require(not selected['enabled'] and input_rule is None,'Discard requires a disabled rule and no replacement.')
                logical.pop(pos);backend_op=None;backend_index=None
        if rule is not None:
            self.backend.verify_protocol(rule)
            for i,existing in enumerate(logical):
                if i==pos or not existing['enabled']:continue
                if existing['rule'] is None:
                    # Do not extend new protocol behavior into an unverified
                    # same-family packet scope. Legacy TCP/UDP bounded behavior
                    # is retained; newer capability cannot guess disjointness.
                    record=existing.get('entry',(None,None,None))[2]
                    fields=record[0].split() if isinstance(record,list) and record and isinstance(record[0],str) else []
                    dangerous_any=len(fields)>=6 and fields[1]=='any' and any(c in fields[2]+fields[4] for c in ':,')
                    require(existing['family']!=rule['family'] or (not expanded_rule(rule) and not dangerous_any),
                            'Unverified same-family rule may overlap or have an unsafe generic selector. Use local console.')
                else:
                    require(not overlaps(rule,existing['rule']),'Overlapping supported rule detected. Resolve conflict manually.')
        selected_rule=selected['rule'] if selected else None
        bindings=self.backend.interface_bindings(rule,selected_rule)
        routes=self.backend.route_bindings(rule,selected_rule)
        annotations=self.backend.has_annotations(snapshot) or annotated_rule(rule) or annotated_rule(selected_rule)
        profile_guarded=self.backend.has_profiles(snapshot) or profile_rule(rule) or profile_rule(selected_rule)
        routed=bool(routes) or self.backend.has_routed_rules(snapshot)
        require(not (profile_guarded and (annotations or routed)),'Native application profile cannot coexist with annotations or routed rules.')
        guarded=annotations or profile_guarded or routed
        guard=self.reload_guard(snapshot,lines,annotations,profile=profile_guarded) if guarded else None
        if not guarded:self.backend.require_no_live_routed_rules()
        if annotations:
            require(inventory['ruleCapabilities']['annotationSelectors']['available'],'Annotated host reload preimage unavailable. Use local console.')
        if profile_guarded:
            reported=inventory['ruleCapabilities']['applicationProfileSelectors']
            require(reported['available'] and reported['catalogSha256']==guard['profileCatalogSha256'],
                    'Application profile catalogue or exact host preimage changed; preview again.')
        if guard is not None and not (annotations or profile_guarded):
            reported_policy=inventory['ruleCapabilities']['routeSelectors']
            require(reported_policy['liveReloadQualified'] and reported_policy['reloadPolicyDigest']==guard['reloadPolicyDigest'],
                    'Live routed reload preimage changed or is unsupported. Use local console.')
        observed={item['name']:item['index'] for item in inventory['ruleCapabilities']['directionSelectors']['interfaces']}
        require(all(observed.get(name)==index for name,index in bindings.items()),
                'Network interface changed since inventory. Preview again.')
        reported={item['family']:item['available'] for item in inventory['ruleCapabilities']['routeSelectors']['families']}
        require(all(reported.get(item['family']) is True and item['reloadPolicyDigest']==inventory['ruleCapabilities']['routeSelectors']['reloadPolicyDigest'] for item in routes),'Forwarding or UFW reload policy changed since inventory. Preview again.')
        if backend_op is not None:self.backend.validate_syntax(backend_op,rule,backend_index,lines)
        require(self.backend.interface_bindings(rule,selected['rule'] if selected else None)==bindings,'Network interface changed during preflight. Preview again.')
        require(self.backend.route_bindings(rule,selected_rule)==routes,'Forwarding changed during preflight. Preview again.')
        if guarded:require(self.reload_guard_for(snapshot,lines,guard)==guard,'Live routed reload preimage changed during preflight.')
        else:self.backend.require_no_live_routed_rules()
        require(self.backend.snapshot()==snapshot and self.backend.status()==lines and self.disabled_preimage()==raw,
                'Firewall changed during preflight. Preview again.')
        now=self.clock();self.plans={k:v for k,v in self.plans.items() if v['expires']>now}
        require(len(self.plans)<64,'Too many active previews. Wait and retry.')
        change_id=secrets.token_hex(24)
        desired={'create':('absent','active'),'update':('active','active'),'delete':('active','absent'),
                 'rule-disable':('active','disabled'),'rule-enable':('disabled','active'),'rule-discard':('disabled','absent')}[operation]
        transition=dict(before=desired[0],after=desired[1])
        self.plans[change_id]=dict(actor=actor,operation=operation,index=backend_index,rule=rule,backendOp=backend_op,desiredTransition=transition,
             originalRule=selected['rule'] if selected else None,logicalPosition=(pos+1) if pos is not None else None,expected=[r['rule'] for r in logical if r['enabled']],
             expectedFamilies=[r['family'] for r in logical if r['enabled']],disabled=self.disabled_records(logical),interfaceBindings=bindings,routeBindings=routes,routeGuard=guard,
             expires=now+PREVIEW_SECONDS,fingerprint=self.state_fingerprint(snapshot,lines,raw))
        before=lines[index-1] if index else ('Disabled rule (not enforced by UFW)' if selected else None)
        return dict(changeId=change_id,operation=operation,before=before,after=rule,
                    selectedRule=selected['rule'] if selected else None,logicalPosition=(pos+1) if pos is not None else None,
                    desiredTransition=transition,interfaceBindings=bindings,routeBindings=routes,expiresIn=PREVIEW_SECONDS,rollbackSeconds=ROLLBACK_SECONDS,protectedPorts=sorted(protected),
                    warning=('Per-rule logging can increase kernel log volume; native limit is 3/minute with burst 10. ' if (rule or {}).get('logMode','none')!='none' else '')+'Verify external reachability before confirmation; out-of-band access required. Disabling a deny/reject or enabling an allow can open traffic. Disabled rules are not active until explicitly enabled. Do not edit UFW outside WallForge during a transaction.')

    def preview_toggle(self,actor,operation):
        require(not self.pending(), 'A firewall changeset is already pending.')
        require(self.disabled_preimage() is None,'Restore or discard disabled rules before changing firewall-wide state.')
        before=self.backend.state();target='active' if operation=='enable' else 'inactive'
        require(before!=target,'Firewall already has requested state.')
        snapshot=self.backend.toggle_snapshot()
        require(not self.backend.has_routed_rules(snapshot) and not self.backend.has_annotations(snapshot) and not self.backend.has_profiles(snapshot),'Routed, annotated or application profile rules present; firewall-wide state changes require local console until global policy is qualified.')
        self.backend.require_no_live_routed_rules()
        now=self.clock();self.plans={k:v for k,v in self.plans.items() if v['expires']>now}
        require(len(self.plans)<64,'Too many active previews. Wait and retry.')
        change_id=secrets.token_hex(24)
        self.plans[change_id]=dict(kind='toggle',actor=actor,operation=operation,target=target,expires=now+PREVIEW_SECONDS,fingerprint=fingerprint(snapshot,[before]))
        return dict(changeId=change_id,operation=operation,before=before,after=None,expiresIn=PREVIEW_SECONDS,rollbackSeconds=ROLLBACK_SECONDS,protectedPorts=sorted(self.backend.protected_ports()),warning='Firewall-wide state change may expose services or interrupt SSH. Out-of-band access required. Verify reachability before confirmation; automatic rollback otherwise.')

    def apply_toggle(self,actor,change_id,plan):
        require(self.disabled_preimage() is None,'Disabled-rule state changed; preview again.')
        before=[self.backend.state()];snapshot=self.backend.toggle_snapshot()
        require(not self.backend.has_routed_rules(snapshot) and not self.backend.has_annotations(snapshot) and not self.backend.has_profiles(snapshot),'Routed, annotated or application profile rules present; use local console.')
        self.backend.require_no_live_routed_rules()
        require(fingerprint(snapshot,before)==plan['fingerprint'],'Firewall changed since preview. Preview again.')
        pending=dict(kind='toggle',changeId=change_id,actor=actor,boot=self.boot(),deadline=self.clock()+ROLLBACK_SECONDS,deadlineUtc=self.wall()+ROLLBACK_SECONDS,snapshot=snapshot,before=before,after=None,protectedPorts=sorted(self.backend.protected_ports()))
        self.save(pending)
        try:
            self.record('apply-start',actor,change_id,operation=plan['operation'],before=before)
            self.backend.require_no_live_routed_rules()
            self.backend.toggle(plan['target'])
            self.backend.require_no_live_routed_rules()
            after=[self.backend.state()];pending['after']=after
            pending['afterFingerprint']=fingerprint(self.backend.toggle_snapshot(),after)
            self.save(pending)
            require(self.clock()<pending['deadline'],'Apply exceeded confirmation window.')
            self.record('applied-pending',actor,change_id,after=after)
            return self.public_pending(pending)
        except Exception:
            self.recover(force=True)
            raise

    def apply(self, actor, change_id):
        require(not self.pending(), 'A firewall changeset is already pending.')
        require(change_id in self.plans, 'Preview expired or invalid.')
        plan = self.plans.pop(change_id)
        require(plan['actor']==actor and plan['expires'] > self.clock(), 'Preview expired or invalid.')
        if plan.get('kind')=='toggle':
            return self.apply_toggle(actor,change_id,plan)
        before=self.backend.status();snapshot=self.backend.snapshot();raw=self.disabled_preimage()
        require(self.state_fingerprint(snapshot,before,raw)==plan['fingerprint'],'Firewall changed since preview. Preview again.')
        protected=self.backend.protected_ports()
        entries=self.backend.entries(snapshot,before)
        self.logical_rows(snapshot,before,entries,raw)
        index,rule,operation=plan['index'],plan['rule'],plan['operation']
        if plan['originalRule'] is not None:
            normalized_rule(plan['originalRule'],protected);self.backend.verify_protocol(plan['originalRule'])
        if rule is not None:
            normalized_rule(rule,protected);self.backend.verify_protocol(rule)
        require(self.backend.interface_bindings(rule,plan['originalRule'])==plan['interfaceBindings'],
                'Network interface changed since preview. Preview again.')
        require(self.backend.route_bindings(rule,plan['originalRule'])==plan['routeBindings'],'Forwarding changed since preview. Preview again.')
        guard=plan.get('routeGuard');profile_guarded=isinstance(guard,dict) and 'profileCatalogSha256' in guard
        annotations=isinstance(guard,dict) and 'hostChains' in guard and not profile_guarded
        guarded=guard is not None or bool(plan['routeBindings']) or self.backend.has_routed_rules(snapshot) or self.backend.has_annotations(snapshot) or self.backend.has_profiles(snapshot)
        if guarded:require(guard is not None and self.reload_guard_for(snapshot,before,guard)==guard,'Live routed reload preimage changed since preview.')
        else:self.backend.require_no_live_routed_rules()
        require(self.backend.snapshot()==snapshot and self.backend.status()==before and self.disabled_preimage()==raw,
                'Firewall changed immediately before apply. Preview again.')
        pending=dict(changeId=change_id,actor=actor,boot=self.boot(),deadline=self.clock()+ROLLBACK_SECONDS,
             deadlineUtc=self.wall()+ROLLBACK_SECONDS,snapshot=snapshot,disabledBefore=raw,before=before,after=None,protectedPorts=sorted(protected),
             operation=operation,selectedRule=plan['originalRule'],resultRule=rule,logicalPosition=plan['logicalPosition'],desiredTransition=plan['desiredTransition'],interfaceBindings=plan['interfaceBindings'],routeBindings=plan['routeBindings'],routeGuard=guard)
        self.save(pending)
        try:
            self.record('apply-start',actor,change_id,operation=operation,index=index,rule=rule,originalRule=plan['originalRule'],logicalPosition=plan['logicalPosition'],before=before)
            require(self.backend.interface_bindings(rule,plan['originalRule'])==plan['interfaceBindings'],
                    'Network interface changed before mutation; rolling back.')
            require(self.backend.route_bindings(rule,plan['originalRule'])==plan['routeBindings'],'Forwarding changed before mutation; rolling back.')
            if guarded:require(self.reload_guard_for(snapshot,before,guard)==guard,'Live routed reload preimage changed before mutation; rolling back.')
            else:self.backend.require_no_live_routed_rules()
            if plan['backendOp'] is not None:self.backend.apply(plan['backendOp'],rule,index,before)
            require(self.backend.interface_bindings(rule,plan['originalRule'])==plan['interfaceBindings'],
                    'Network interface changed during mutation; rolling back.')
            require(self.backend.route_bindings(rule,plan['originalRule'])==plan['routeBindings'],'Forwarding changed during mutation; rolling back.')
            after=self.backend.status();after_snapshot=self.backend.snapshot()
            after_guard=self.reload_guard_for(after_snapshot,after,guard) if guarded else None
            if guarded:
                require(after_guard['reloadPolicyDigest']==guard['reloadPolicyDigest'],'Live routed reload policy changed during mutation; rolling back.')
                if profile_guarded:require(after_guard['profileCatalogSha256']==guard['profileCatalogSha256'],'Application profile catalogue changed during mutation; rolling back.')
            else:self.backend.require_no_live_routed_rules()
            after_entries=self.backend.entries(after_snapshot,after)
            require([e[0] for e in after_entries]==plan['expectedFamilies'] and [e[1] for e in after_entries]==plan['expected'],
                    'Unexpected resulting rule order or contents; rolling back.')
            strip=lambda line:re.sub(r'^\[\s*\d+\]\s*','',line)
            require([(strip(line),entry[2]) for line,entry in zip(before,entries) if entry[1] is None]==
                    [(strip(line),entry[2]) for line,entry in zip(after,after_entries) if entry[1] is None],
                    'Unmanaged rules changed; rolling back.')
            if annotations or profile_guarded:
                pending['routeAfter']=after_guard
                self.save(pending)
            if raw is not None or plan['disabled']:self.save_disabled(after_snapshot,after,plan['disabled'])
            after_raw=self.disabled_preimage()
            self.logical_rows(after_snapshot,after,after_entries,after_raw)
            require(self.backend.snapshot()==after_snapshot and self.backend.status()==after and self.disabled_preimage()==after_raw,
                    'Firewall changed during state commit; rolling back.')
            if guarded:require(self.reload_guard_for(after_snapshot,after,guard)==after_guard,'Live routed state changed during commit; rolling back.')
            else:self.backend.require_no_live_routed_rules()
            pending['after']=after;pending['afterFingerprint']=self.state_fingerprint(after_snapshot,after,after_raw);pending['routeAfter']=after_guard
            self.save(pending)
            require(self.clock()<pending['deadline'],'Apply exceeded confirmation window.')
            self.record('applied-pending',actor,change_id,after=after)
            return self.public_pending(pending)
        except Exception:
            self.recover(force=True)
            raise

    @staticmethod
    def public_pending(pending):
        if not pending:
            return {'pending':False}
        result={key:pending[key] for key in ('changeId','actor','deadlineUtc','before','after')} | {'pending':True}
        for field in ('protectedPorts','operation','selectedRule','resultRule','logicalPosition','desiredTransition','interfaceBindings','routeBindings'):
            if field in pending:result[field]=pending[field]
        return result

    def confirm(self, actor, change_id):
        pending = self.pending()
        require(pending and pending['changeId']==change_id and pending['actor']==actor, 'No matching pending change for this administrator.')
        require(not pending.get('profileRecoveryOnly') and not pending.get('unexpectedProfileDrift'),'Application profile recovery required; confirmation refused while journal is retained.')
        require(not pending.get('unexpectedAnnotationDrift'),'Unexpected annotation drift requires recovery; confirmation refused while journal is retained.')
        require(pending.get('afterFingerprint') and pending['deadline'] > self.clock() and pending['boot']==self.boot(), 'Confirmation window expired.')
        try:
            if pending.get('interfaceBindings') or any(scoped_rule(pending.get(key)) or annotated_rule(pending.get(key)) or profile_rule(pending.get(key)) or (pending.get(key) or {}).get('protocol')=='vrrp' for key in ('selectedRule','resultRule')):
                selected,result=pending.get('selectedRule'),pending.get('resultRule')
                require(self.backend.interface_bindings(selected,result)==pending.get('interfaceBindings',{}),
                        'Network interface changed during confirmation.')
                require(self.backend.route_bindings(selected,result)==pending.get('routeBindings',[]),'Forwarding changed during confirmation.')
                protected=self.backend.protected_ports()
                for r in (selected,result):
                    if r is not None:
                        normalized_rule(r,protected);self.backend.verify_protocol(r)
            if pending.get('kind')=='toggle':
                self.backend.require_no_live_routed_rules()
                actual=fingerprint(self.backend.toggle_snapshot(),[self.backend.state()])
            else:
                snapshot=self.backend.snapshot();lines=self.backend.status()
                if pending.get('routeGuard') is not None or pending.get('routeBindings') or self.backend.has_routed_rules(pending['snapshot']) or self.backend.has_annotations(pending['snapshot']) or self.backend.has_profiles(pending['snapshot']):
                    require(pending.get('routeGuard') is not None and pending.get('routeAfter') is not None and
                            self.reload_guard_for(snapshot,lines,pending['routeGuard'])==pending['routeAfter'],'Live routed postimage changed; confirmation refused.')
                else:self.backend.require_no_live_routed_rules()
                actual=self.state_fingerprint(snapshot,lines,self.disabled_preimage())
        except (Rejected,OSError,ValueError):
            self.recover(force=True)
            raise Rejected('Firewall or desired state could not be verified; rolled back.')
        if actual != pending['afterFingerprint']:
            self.recover(force=True)
            raise Rejected('Firewall drifted during confirmation; rolled back.')
        self.record('confirm-validated',actor,change_id,after=pending['after'])
        self.clear()
        self.record('confirmed',actor,change_id,required=False,after=pending['after'])
        return {'pending':False}

    def package_plan(self,actor,request):
        with self.lock():
            self.recover()
            require(not self.pending() and not self.package_busy() and not legacy_package_busy(),
                    'Wait for pending firewall or package operations before previewing.')
            # The UI reviews one preview at a time. Supersede only this actor's old
            # plan; never evict another actor's unexpired plan to make room.
            now=self.clock()
            self.package_plans={k:v for k,v in self.package_plans.items() if v['expires']>now and v['actor']!=actor}
            require(len(self.package_plans)<PACKAGE_PLAN_ACTORS,
                    'Too many active package plan administrators; wait for another preview to expire.')
        result=package_query({'kind':'plan','request':request})
        public=result['public']
        with self.lock():
            self.recover()
            require(not self.pending() and not self.package_busy() and not legacy_package_busy(),
                    'Operations changed during preview; retry when idle.')
            if not public['canConfirm']:return public
            now=self.clock()
            self.package_plans={k:v for k,v in self.package_plans.items() if v['expires']>now}
            require(len(self.package_plans)<PACKAGE_PLAN_ACTORS,'Too many active package plan administrators; wait for a preview to expire.')
            plan_id=secrets.token_hex(24)
            expiry=self.wall()+PACKAGE_PLAN_SECONDS
            public.update(planId=plan_id,expiresAtUtc=package_utc(expiry))
            self.package_plans[plan_id]=dict(actor=actor,request=request,public=public,fingerprint=result['fingerprint'],
                                            expires=now+PACKAGE_PLAN_SECONDS,expiresEpoch=expiry)
            return public

    def package_confirm(self,actor,plan_id):
        require(isinstance(plan_id,str) and PACKAGE_ID.fullmatch(plan_id),'Invalid package plan ID.')
        require(not self.pending() and not self.package_busy() and not legacy_package_busy(),
                'Wait for pending firewall or package operations.')
        plan=self.package_plans.get(plan_id)
        require(plan and plan['actor']==actor and plan['expires']>self.clock() and plan['expiresEpoch']>self.wall(),
                'Package plan expired or does not belong to this administrator; preview again.')
        prune_package_jobs(self)
        job_id=secrets.token_hex(24)
        job=dict(jobId=job_id,actor=actor,boot=self.boot(),state='queued',queuedEpoch=self.wall(),
                 request=plan['request'],fingerprint=plan['fingerprint'],expiresEpoch=plan['expiresEpoch'],
                 changes=plan['public']['changes'],startedAtUtc=None,finishedAtUtc=None,error=None)
        self.record('package-transaction-requested',actor,job_id,operation=job['request']['operation'],
                    count=len(job['changes']))
        save_package_job(self,job)
        write_atomic(self.state/'package-active.json',json.dumps({'jobId':job_id}).encode())
        self.package_plans.pop(plan_id,None)
        try:run_fixed('/usr/bin/systemctl',['start','--no-block',f'wallforge-package@{job_id}.service'],timeout=8)
        except (Rejected,OSError):
            # Dispatch failure is ambiguous: leave reserved until worker status is reconciled.
            self.record('package-transaction-dispatch-uncertain',actor,job_id,required=False)
        return {'jobId':job_id,'state':'queued'}

    def package_status(self,actor,job_id):
        reconcile_package_active(self)
        if job_id is None:
            jobs=[j for j in package_job_records(self) if j['actor']==actor]
            job=max(jobs,key=lambda j:j['queuedEpoch'],default=None)
        else:
            job=read_package_job(self,job_id)
            require(job is not None and job['actor']==actor,'Package job not found for this administrator.')
        if job and job['state'] in ('queued','running') and package_active_id(self)!=job['jobId']:
            # Power loss between durable job record and lease creation/dispatch.
            job.update(state='interrupted',finishedAtUtc=package_utc(),error='Package job reservation was interrupted; inspect local package state.')
            save_package_job(self,job)
            self.record('package-transaction-interrupted',actor,job['jobId'],required=False)
        return public_package_job(job)

    def dispatch(self, actor, request):
        op = request.get('op')
        # Read-only systemd/APT/journal calls must not hold the firewall rollback lock.
        # The independent timer can recover a pending mutation even if a slow inventory is running.
        if op=='packages-upgradable':
            keys(request,('op','actor','q','limit','offset'))
            return package_query({'kind':'list','q':request['q'],'limit':request['limit'],'offset':request['offset']})
        if op=='packages-plan':
            keys(request,('op','actor','request'))
            return self.package_plan(actor,request['request'])
        if op=='firewall-framework-provenance':
            keys(request,('op','actor'))
            require(self.clock()>=self.p5a_next_read,'Framework provenance refresh is busy; wait before refreshing.')
            try:
                result=p5a_framework_inventory('isolated-container' if isinstance(self.backend,DockerLabBackend) else 'native-host')
                authorize_actor(actor)  # Current local role/account after the bounded read.
                return result
            finally:self.p5a_next_read=self.clock()+3
        if op=='firewall-status-details':
            keys(request,('op','actor'))
            require(self.clock()>=self.d1_next_read,'Status details refresh is busy; wait before refreshing.')
            try:
                result=d1_status_details(observe=not self.journal.exists())
                authorize_actor(actor)  # Do not return data after a concurrent local role/account revocation.
                return result
            finally:self.d1_next_read=self.clock()+3
        if op=='firewall-application-profiles':
            keys(request,('op','actor'))
            return profile_catalogue(self.backend)
        if op=='services-inventory':
            keys(request,('op','actor'))
            return services_inventory()
        if op=='services-logs':
            keys(request,('op','actor','unit'))
            return service_logs(request['unit'])
        with self.lock():
            self.recover()
            if op=='packages-confirm':
                keys(request,('op','actor','planId'))
                return self.package_confirm(actor,request['planId'])
            if op=='packages-job':
                keys(request,('op','actor','jobId'))
                return self.package_status(actor,request['jobId'])
            if op in ('preview','apply','services-action'):
                require(not self.package_busy(),'A package installation is in progress.')
            if op=='services-action':
                return service_mutation(self,actor,request)
            if op=='preview':
                keys(request, ('op','actor','change'))
                return self.preview(actor,request['change'])
            if op=='firewall-rules':
                keys(request,('op','actor'))
                return self.rule_inventory()
            if op=='status':
                keys(request, ('op','actor'))
                return self.public_pending(self.pending())
            if op=='history':
                keys(request, ('op','actor'))
                return audit_history(self.state)
            keys(request, ('op','actor','changeId'))
            change_id = request['changeId']
            require(isinstance(change_id,str) and re.fullmatch('[0-9a-f]{48}',change_id), 'Invalid changeset ID.')
            if op=='apply':
                return self.apply(actor,change_id)
            if op=='confirm':
                return self.confirm(actor,change_id)
            if op=='rollback':
                pending = self.pending()
                require(pending and pending['changeId']==change_id, 'No matching pending change.')
                self.recover(force=True)  # Any authorized admin may make host safer by cancelling.
                return {'pending':False}
            raise Rejected('Unsupported agent operation.')


# Fixed package and service catalogue; never pass arbitrary names or shell strings to host commands.
CATALOG = {'ufw':'ufw.service','openssh-server':'ssh.service','nginx':'nginx.service'}
SERVICE_ACTIONS = {'nginx.service':('start','stop','restart','enable','disable'), 'ssh.service':('start','enable')}
INSTALLABLE = ('openssh-server','nginx','ufw')
UNIT = re.compile(r'[A-Za-z0-9_.@:\\-]{1,180}\.service')


def selected_package_policy():
    # A single bounded snapshot, without creating/updating shared binary APT caches. No locks or writes.
    args=['-o','Dir::Cache::pkgcache=','-o','Dir::Cache::srcpkgcache=','policy',*CATALOG]
    for attempt in range(2):
        try:
            output=run_fixed('/usr/bin/apt-cache',args,timeout=8)
            break
        except AptPolicyFailed as error:
            if error.retryable and attempt==0:
                time.sleep(0.1)
                continue
            return {}, 'retryable' if error.retryable else 'unavailable'
        except (Rejected, UnicodeError):
            return {}, 'unavailable'
    values={}; package=None
    for line in output.splitlines():
        if line and not line[0].isspace() and line.endswith(':'):
            package=line[:-1] if line[:-1] in CATALOG else None
            if package: values[package]={}
        elif package and ':' in line:
            key,value=(part.strip() for part in line.split(':',1))
            if key in ('Installed','Candidate') and re.fullmatch(r'(?:\(none\)|[A-Za-z0-9.+:~\-]{1,180})',value):
                values[package][key]=value
    return values, 'ready'


def services_inventory():
    files=run_fixed('/usr/bin/systemctl',['list-unit-files','--type=service','--no-legend','--no-pager','--plain'])
    units=run_fixed('/usr/bin/systemctl',['list-units','--all','--type=service','--no-legend','--no-pager','--plain'])
    rows={}
    for line in files.splitlines():
        fields=line.split()
        if len(fields)>=2 and UNIT.fullmatch(fields[0]):
            rows[fields[0]]={'unit':fields[0],'boot':fields[1],'load':'not loaded','active':'unknown','sub':'unknown','actions':list(SERVICE_ACTIONS.get(fields[0],()))}
    for line in units.splitlines():
        fields=line.split(maxsplit=4)
        if len(fields)>=4 and UNIT.fullmatch(fields[0]):
            row=rows.setdefault(fields[0],{'unit':fields[0],'boot':'unknown','actions':list(SERVICE_ACTIONS.get(fields[0],()))})
            row.update(load=fields[1],active=fields[2],sub=fields[3])
    require(len(rows)<=1500,'Too many service units; inspect locally.')
    catalog=[]
    policies,status=selected_package_policy()
    for package,unit in CATALOG.items():
        tags=policies.get(package,{})
        ready=status=='ready' and 'Installed' in tags and 'Candidate' in tags
        metadata_state='ready' if ready else ('unavailable' if status=='ready' else status)
        installed=tags['Installed'] if ready else 'unknown';candidate=tags['Candidate'] if ready else 'unknown'
        job=run_fixed('/usr/bin/systemctl',['show',f'wallforge-install@{package}.service','--property=ActiveState,Result','--value'])
        catalog.append(dict(package=package,unit=unit,installed=installed,candidate=candidate,job=job.strip().splitlines(),metadataState=metadata_state))
    return {'units':[rows[k] for k in sorted(rows)],'catalog':catalog}


def redact_log(value):
    # Journal content remains potentially sensitive; expose only selected units to admins and remove common token patterns.
    value=re.sub(r'(?i)(password|passwd|secret|token|authorization|api[_-]?key)(\s*[:=]\s*)[^\s;,]+',r'\1\2[REDACTED]',value)
    value=re.sub(r'(?i)bearer\s+\S+','Bearer [REDACTED]',value)
    return ''.join(ch for ch in value[:1000] if ch.isprintable())


def service_logs(unit):
    require(isinstance(unit,str) and unit in CATALOG.values(), 'Logs are restricted to selected service units.')
    output=run_fixed('/usr/bin/journalctl',['--unit',unit,'--lines=50','--no-pager','--output=json','--output-fields=MESSAGE,__REALTIME_TIMESTAMP'])
    entries=[]
    for line in output.splitlines():
        if line.startswith('-- No entries --'):continue
        item=json.loads(line);msg=item.get('MESSAGE','')
        if isinstance(msg,str): entries.append(dict(timestamp=str(item.get('__REALTIME_TIMESTAMP',''))[:24],message=redact_log(msg)))
    return {'entries':entries[-50:]}


def fixed_initial_absent(package):
    require(package in INSTALLABLE,'Package not in fixed initial-install list.')
    proc=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Status}',package],stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5,check=False,
                        env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
    if proc.returncode==1 and not proc.stdout:return True
    require(proc.returncode==0 and len(proc.stdout)<=128,'Unable to verify fixed package is absent.')
    return proc.stdout.decode('utf-8').strip() in ('deinstall ok config-files','unknown ok not-installed')


def service_mutation(agent,actor,request):
    keys(request,('op','actor','unit','action','acknowledged'))
    require(request['acknowledged'] is True,'Explicit confirmation required.')
    unit,action=request['unit'],request['action']
    require(isinstance(unit,str) and isinstance(action,str),'Invalid service request.')
    require(not agent.pending(),'A firewall changeset is pending; wait for confirmation or rollback.')
    if action=='install':
        require(unit in INSTALLABLE,'Package not in selected catalogue.')
        require(fixed_initial_absent(unit),'Fixed selected package must be absent; use reviewed upgrade or local maintenance.')
        # Package installs are delegated to a fixed root-owned systemd unit, not an unrestricted shell.
        for package in INSTALLABLE:
            state=run_fixed('/usr/bin/systemctl',['show',f'wallforge-install@{package}.service','--property=ActiveState','--value']).strip()
            require(state not in ('active','activating','deactivating','reloading'),'A package operation is already running.')
        command=['start','--no-block',f'wallforge-install@{unit}.service']
    else:
        require(unit in SERVICE_ACTIONS and action in SERVICE_ACTIONS[unit],'Protected, unsupported, or invalid lifecycle operation.')
        if unit=='nginx.service' and action in ('stop','restart','disable'):
            # Refuse disruption when nginx may be the trusted WallForge reverse proxy.
            config=run_fixed('/usr/sbin/nginx',['-T'])
            require(not re.search(r'(?<![0-9])544[34](?![0-9])' if isinstance(agent.backend,DockerLabBackend) else r'(?<![0-9])5443(?![0-9])',config),'Nginx configuration references the WallForge management port; use local recovery access.')
        command=['start',f"wallforge-boot-policy@{unit.removesuffix('.service')}-{action}.service"] if action in ('enable','disable') else [action,unit]
    change_id=secrets.token_hex(24)
    agent.record('service-operation-requested',actor,change_id,unit=unit,operation=action)
    run_fixed('/usr/bin/systemctl',command,timeout=35)
    agent.record('service-operation-dispatched',actor,change_id,unit=unit,operation=action)
    return {'accepted':True,'operation':action,'unit':unit}


def local_record(path,name):
    with pathlib.Path(path).open(encoding='utf-8') as stream:
        for line in stream:
            if line.startswith(name+':'):
                return line.rstrip('\n').split(':')
    return None


def authorize_actor(actor, passwd_path='/etc/passwd', group_path='/etc/group', shadow_path='/etc/shadow'):
    require(isinstance(actor,str) and len(actor)<=32 and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}\$?',actor), 'Invalid administrator identity.')
    # Match the API's explicit local files, not unrelated NSS/LDAP identities.
    account=local_record(passwd_path,actor)
    admin=local_record(group_path,'wallforge-admin')
    require(account is not None and len(account)==7 and admin is not None and len(admin)==4,'Administrator is not authorized.')
    uid,gid,admin_gid=int(account[2]),int(account[3]),int(admin[2])
    require(1000<=uid!=65534 and (gid==admin_gid or actor in admin[3].split(',')), 'Administrator is not authorized.')
    # The unprivileged API does not read shadow; privileged mutations re-check local account state.
    # Only the matching entry is retained briefly; never emit/persist password hash.
    record=local_record(shadow_path,actor)
    require(record is not None and len(record)>=8 and record[1] and record[1][0] not in '!*', 'Administrator account is locked or unavailable.')
    record[1]=''
    today=int(time.time()//86400)
    require(not record[7] or int(record[7])<0 or int(record[7])>today, 'Administrator account is expired.')
    require(not record[2] or int(record[2])!=0, 'Administrator password change required.')
    require(not record[2] or not record[4] or int(record[4])<0 or int(record[2])+int(record[4])>=today, 'Administrator password is expired.')


def read_request(conn):
    data = b''
    deadline=time.monotonic()+2
    while b'\n' not in data and len(data) <= MAX_MESSAGE:
        remaining=deadline-time.monotonic()
        require(remaining>0,'Request read deadline exceeded.')
        conn.settimeout(remaining)
        chunk = conn.recv(min(4096,MAX_MESSAGE+1-len(data)))
        if not chunk:
            break
        data += chunk
    require(data.endswith(b'\n') and data.count(b'\n')==1 and len(data)<=MAX_MESSAGE, 'Invalid or oversized request.')
    request = strict_json(data)
    require(isinstance(request,dict), 'Invalid request.')
    return request


def serve(agent):
    uid = pwd.getpwnam('wallforge-api').pw_uid
    gid = grp.getgrnam('wallforge-api').gr_gid
    SOCKET.parent.mkdir(mode=0o750,exist_ok=True)
    os.chown(SOCKET.parent,0,gid)
    os.chmod(SOCKET.parent,0o750)
    SOCKET.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(SOCKET))
        os.chown(SOCKET,0,gid)
        os.chmod(SOCKET,0o660)
        server.listen(8)
        server.settimeout(1)
        while True:
            try:
                with agent.lock():
                    agent.recover()
            except Exception:
                audit('watchdog-recovery-failed','system','')
            try:
                conn,_ = server.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    _,peer_uid,_ = struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    require(peer_uid==uid, 'Unauthorized agent peer.')
                    request=read_request(conn)
                    actor=request.get('actor')
                    authorize_actor(actor)
                    result={'ok':True,'data':agent.dispatch(actor,request)}
                except (Rejected,ValueError,TypeError,KeyError,socket.timeout,UnicodeError) as exc:
                    result={'ok':False,'error':str(exc) if isinstance(exc,Rejected) else 'Invalid request.'}
                except Exception:
                    audit('agent-error','system','')
                    result={'ok':False,'error':'Agent error; see local journal. Pending rollback remains protected.'}
                try:
                    conn.sendall(json.dumps(result,separators=(',',':')).encode()+b'\n')
                except OSError:
                    pass  # Disconnect cannot cancel a pending rollback.


def main():
    parser=argparse.ArgumentParser()
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--recover',action='store_true')
    mode.add_argument('--recover-now',action='store_true')
    mode.add_argument('--restore-before-ufw',action='store_true')
    mode.add_argument('--package-job')
    options=parser.parse_args()
    if os.geteuid()!=0:
        raise SystemExit('WallForge safe apply agent requires root.')
    os.umask(0o077)
    STATE.mkdir(mode=0o700,exist_ok=True)
    info=STATE.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700,'Untrusted rollback state directory.')
    if pathlib.Path('/.dockerenv').exists():
        require_docker_lab_marker()
        agent=SafeApply(DockerLabBackend(), boot=docker_boot_id)
    else:
        agent=SafeApply(Backend())
    if options.package_job is not None:
        raise SystemExit(0 if run_package_job(agent,options.package_job) else 1)
    with agent.lock():
        if options.restore_before_ufw:
            pending=agent.pending()
            if pending and pending['boot']!=agent.boot():
                agent.mark_unqualified_owned_drift(pending)
                if pending.get('kind')=='toggle':
                    agent.backend.restore_toggle_files(pending['snapshot'])
                else:
                    agent.backend.restore_files(pending['snapshot'])
                    if 'disabledBefore' in pending:agent.restore_disabled(pending['disabledBefore'])
                agent.record('boot-preimage-restored',pending['actor'],pending['changeId'],required=False)
            # Keep journal until live UFW status is checked by agent/recovery after boot.
            return
        agent.recover(force=not options.recover)  # restart restores unconfirmed work immediately.
    if not options.recover and not options.recover_now:
        serve(agent)

if __name__=='__main__':
    main()
