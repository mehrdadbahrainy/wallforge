#!/usr/bin/env python3
"""Fresh local Docker writable lab; no daemon reconfiguration, host mounts or privileged mode."""
import argparse
import getpass
import hashlib
import json
import pathlib
import secrets
import ssl
import subprocess
import tempfile
import tarfile
import time
import urllib.request


def docker(*args, capture=False, input=None):
    # Binary stdin preserves exact LF and secret bytes on Windows (text=True converts LF to CRLF).
    result = subprocess.run(['docker', *args], check=True,
                            input=input.encode('utf-8') if input is not None else None,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout.decode('utf-8') if capture else None


def inspect(*args):
    return json.loads(docker(*args, capture=True))[0]


def check(value, message):
    if not value:
        raise RuntimeError(message)


def verify(c, net, name, port, image, reduced_ci=False):
    h = c['HostConfig']
    check(c['Image'] == image and c['Name'] == '/' + name and c['Config']['Hostname'] == name,
          'Unexpected image/container identity')
    check(not h['Privileged'] and h['CgroupnsMode'] == 'private'
          and h['NetworkMode'] == name and h.get('PidMode', '') == ''
          and h.get('IpcMode') == 'private' and not h.get('UTSMode')
          and not h.get('UsernsMode') and c['Config']['Tty'], 'Container namespaces/console are not the launch contract')
    for key in ('Binds', 'Mounts', 'VolumesFrom', 'Devices', 'DeviceRequests', 'CapDrop',
                'ExtraHosts', 'Links', 'GroupAdd', 'Dns', 'DnsOptions', 'DnsSearch'):
        check(not h.get(key), 'Unexpected Docker permission/configuration: ' + key)
    # Engine 28/API 1.48+ exposes only the container's own private cgroup mount writable.
    # No other security option (in particular LSM/seccomp override or systempaths unmask).
    check(h.get('SecurityOpt') == ['writable-cgroups=true'], 'Unexpected Docker security options')
    check(set(c.removeprefix('CAP_') for c in h.get('CapAdd') or []) == ({'NET_ADMIN'} if reduced_ci else {'NET_ADMIN', 'SYS_ADMIN'}), 'Unexpected capability set')
    check(h.get('Tmpfs') == {'/run': 'rw,nosuid,nodev', '/run/lock': 'rw,nosuid,nodev'}
          and all(m['Type'] == 'tmpfs' and m['Destination'] in ('/run', '/run/lock')
                  for m in c.get('Mounts', [])), 'Unexpected mounts')
    check(not h['PublishAllPorts'] and h['PortBindings'] ==
          {'5443/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(port)}]}, 'Unexpected port exposure')
    check(set(c['NetworkSettings']['Networks']) == {name}
          and net['Name'] == name and net['Driver'] == 'bridge' and net['Scope'] == 'local'
          and net['EnableIPv6'] and set(net.get('Containers') or {}) == {c['Id']},
          'Dedicated dual-stack bridge is absent or has unexpected peers')
    check(c['State']['Running'], 'Container is not running')


def reach(url, cert):
    ctx = ssl.create_default_context(cafile=str(cert))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    for _ in range(30):
        try:
            with opener.open(url + '/api/health', timeout=3) as response:
                body=json.load(response)
                check(response.status==200 and body.get('status')=='ok' and body.get('version')=='0.4.0' and body.get('channel')=='versioned-build', 'Unexpected candidate health response')
            return
        except (OSError, ValueError):
            time.sleep(2)
    raise RuntimeError('Host-loopback TLS health never became ready')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=pathlib.Path, required=True)
    parser.add_argument('--sha256', required=True, help='Expected exact candidate archive SHA-256 from trusted source')
    parser.add_argument('--port', type=int, default=5843)
    parser.add_argument('--confirm-disposable', action='store_true', required=True)
    parser.add_argument('--acceptance', action='store_true', help='Run mutation/recovery acceptance in fresh lab; leave it for inspection')
    parser.add_argument('--ci-host-proof', action='store_true',
                        help='GitHub-hosted CI only: prove private cgroup subtree on the actual Docker host before installation')
    args = parser.parse_args()
    check(1024 <= args.port <= 65535, 'Invalid host-loopback port')
    check(hashlib.sha256(args.archive.read_bytes()).hexdigest() == args.sha256.lower(), 'Archive integrity mismatch')
    with tarfile.open(args.archive, 'r:gz') as archive:
        version=archive.getmember('./VERSION.txt')
        check(version.isfile() and version.size<=64 and archive.extractfile(version).read().decode('ascii').strip()=='0.4.0',
              'Expected unpublished versioned build VERSION 0.4.0')
    import os
    check(not os.environ.get('DOCKER_HOST'), 'Explicit remote daemon override is unsupported')
    if args.ci_host_proof:
        check(args.acceptance and os.environ.get('GITHUB_ACTIONS') == 'true' and os.name == 'posix',
              'Host proof is reserved for hosted acceptance')
    endpoint = inspect('context', 'inspect')['Endpoints']['docker']['Host']
    check(endpoint.startswith(('unix:///', 'npipe:////./pipe/')), 'Only a local Docker Engine is supported')
    api = docker('version', '--format', '{{.Server.APIVersion}}', capture=True).strip()
    try:
        version = tuple(int(part) for part in api.split('.'))
    except ValueError:
        version = ()
    check(len(version) == 2 and version >= (1, 48),
          'Requires Docker Engine 28/API 1.48+ for private writable cgroups; no unsafe fallback')
    check(docker('info', '--format', '{{.CgroupVersion}}', capture=True).strip() == '2',
          'Requires cgroup v2; no unsafe fallback')
    name = 'wf-writable-' + secrets.token_hex(5)
    url = f'https://127.0.0.1:{args.port}'
    created = False
    with tempfile.TemporaryDirectory(prefix=name) as tmp:
        tmp = pathlib.Path(tmp)
        (tmp/'Dockerfile').write_text('FROM ubuntu:24.04\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv ca-certificates openssl python3 dbus\n')
        try:
            docker('build', '-t', name, str(tmp))
            image = inspect('image', 'inspect', name)['Id']
            docker('network', 'create', '--ipv6', name)
            net = inspect('network', 'inspect', name)
            check(net['Driver'] == 'bridge' and not net.get('Containers'), 'Network is not a new bridge')
            docker('run', '-d', '--tty', '--env', 'container=docker', '--name', name, '--hostname', name, '--network', name,
                   '--cgroupns=private', '--ipc=private', '--security-opt', 'writable-cgroups=true',
                   '--cap-add=NET_ADMIN', *([] if args.ci_host_proof else ['--cap-add=SYS_ADMIN']),
                   '--tmpfs', '/run:rw,nosuid,nodev', '--tmpfs', '/run/lock:rw,nosuid,nodev',
                   '--stop-signal', 'SIGRTMIN+3', '--restart=no', '-p', f'127.0.0.1:{args.port}:5443',
                   '--entrypoint', '/bin/bash', image, '-c',
                   'set -eu; printf "systemd startup cgroup: "; cat /proc/self/cgroup; printf "systemd startup cgroup filesystem: "; stat -fc %T /sys/fs/cgroup; findmnt -rn -o FSTYPE,VFS-OPTIONS,FSROOT --mountpoint /sys/fs/cgroup; test "$(cat /proc/self/cgroup)" = "0::/" || { echo "Private cgroup path check failed" >&2; exit 31; }; test "$(findmnt -rn -o FSTYPE --mountpoint /sys/fs/cgroup)" = cgroup2 || { echo "Private cgroup filesystem check failed" >&2; exit 32; }; findmnt -rn -o VFS-OPTIONS --mountpoint /sys/fs/cgroup | grep -Eq "(^|,)rw(,|$)" || { echo "Private cgroup mount is not writable" >&2; exit 33; }; export SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=info; exec /lib/systemd/systemd')
            created = True
            for _ in range(40):
                c = inspect('inspect', name)
                check(c['State']['Running'], 'Systemd startup failed before WallForge; no isolation weakening attempted')
                if subprocess.run(['docker','exec',name,'systemctl','list-units','--all','--type=service','--no-pager'],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('Systemd did not become ready')
            verify(inspect('inspect', name), inspect('network', 'inspect', name), name, args.port, image, args.ci_host_proof)
            if args.ci_host_proof:
                # Only the fixed checked-out CI proof script and generated fixture name.
                # This runs BEFORE copying/installing the candidate or any acceptance writes.
                proof = pathlib.Path(__file__).resolve().parents[1] / 'ci' / 'assert-private-cgroup.sh'
                check(proof.is_file(), 'Hosted private cgroup proof script is absent')
                subprocess.run(['/usr/bin/bash', str(proof), name], check=True)
            docker('exec', name, 'bash', '-ec', 'test "$(cat /proc/1/comm)" = systemd; grep -q "^0::/init.scope" /proc/1/cgroup; findmnt -rn -o VFS-OPTIONS --mountpoint /sys/fs/cgroup | grep -Eq "(^|,)rw(,|$)"; test -d /sys/fs/cgroup/init.scope; install -d -m 0755 /etc/wallforge /bundle')
            docker('exec', '-i', name, 'bash', '-ec', 'umask 077; cat >/etc/wallforge/docker-writable-lab; chmod 0444 /etc/wallforge/docker-writable-lab',
                   input=f'wallforge-docker-writable-v1 {name}\n')
            docker('cp', str(args.archive.resolve()), name + ':/bundle.tar.gz')
            docker('exec', name, 'bash', '-ec', f'echo "{args.sha256.lower()}  /bundle.tar.gz" | sha256sum -c; tar -xzf /bundle.tar.gz -C /bundle; bash /bundle/install-docker-writable.sh')
            docker('exec', name, 'useradd', '-m', '-s', '/bin/bash', '-G', 'wallforge-admin', 'wfadmin')
            password = secrets.token_urlsafe(27) if args.acceptance else getpass.getpass('Choose new lab administrator password: ')
            check(len(password) >= 12 and '\n' not in password and '\r' not in password and ':' not in password, 'Choose a password with at least twelve characters and no colon/newline')
            docker('exec', '-i', name, 'chpasswd', input=f'wfadmin:{password}\n')
            cert = tmp/'localhost.crt'
            docker('cp', name + ':/opt/wallforge/tls/localhost.crt', str(cert))
            reach(url, cert)
            if args.acceptance:
                if args.ci_host_proof:
                    docker('exec', '-i', '-e', 'WALLFORGE_CI_SANDBOX_PROOF=1', name, 'bash', '-s', '--', 'installed',
                           input=proof.with_name('assert-effective-unit-sandbox.sh').read_text(encoding='utf-8'))
                docker('exec', '-e', 'WALLFORGE_DISPOSABLE_LAB=1', name, 'python3', '/bundle/docker-writable-acceptance.py')
                reach(url, cert)
                docker('restart', name)
                reach(url, cert)
                if args.ci_host_proof:
                    subprocess.run(['/usr/bin/bash', str(proof), name], check=True)
                    docker('exec', '-i', '-e', 'WALLFORGE_CI_SANDBOX_PROOF=1', name, 'bash', '-s', '--', 'installed',
                           input=proof.with_name('assert-effective-unit-sandbox.sh').read_text(encoding='utf-8'))
                docker('exec', '-e', 'WALLFORGE_DISPOSABLE_LAB=1', name, 'python3', '/bundle/docker-writable-acceptance.py', 'post-restart')
                docker('exec', '-e', 'WALLFORGE_DISPOSABLE_LAB=1', name, 'python3', '/bundle/package-transactions-native.py')
                reach(url, cert)
                docker('restart', name)
                reach(url, cert)
                if args.ci_host_proof:
                    subprocess.run(['/usr/bin/bash', str(proof), name], check=True)
                    docker('exec', '-i', '-e', 'WALLFORGE_CI_SANDBOX_PROOF=1', name, 'bash', '-s', '--', 'installed',
                           input=proof.with_name('assert-effective-unit-sandbox.sh').read_text(encoding='utf-8'))
                docker('exec', '-e', 'WALLFORGE_DISPOSABLE_LAB=1', name, 'python3', '/bundle/package-transactions-native.py', 'post-ssh-restart')
                reach(url, cert)
            verify(inspect('inspect', name), inspect('network','inspect',name), name, args.port, image, args.ci_host_proof)
            print(f'PASS local TLS health and isolation contract: {url}; container={name}; user=wfadmin')
            if args.acceptance:
                print('Acceptance fixture password is not logged; use docker exec -it ' + name + ' passwd wfadmin to choose your lab password.')
            print('The self-signed certificate is unique to this lab. Do not ignore certificate warnings for unrelated hosts.')
        except Exception:
            if created:
                subprocess.run(['docker','logs','--tail','50',name],check=False)
                subprocess.run(['docker','inspect','--format','{{.State.Status}} {{.State.Error}} {{.State.ExitCode}}',name],check=False)
                subprocess.run(['docker','stop',name],check=False)
            print('Lab did not pass; only newly created resources retained for diagnostics: ' + name)
            raise


if __name__ == '__main__':
    main()
