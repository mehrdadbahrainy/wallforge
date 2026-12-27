# Isolated writable Docker lab — unpublished candidate (#21)

**Status:** Exact integrated local 0.3.1 bd338cd7 passed actual fresh isolated Windows Docker and installed Chrome acceptance, including live IPv4/IPv6 rules, selected services, independent timer and real Docker restart. The two hosted Linux systemd cgroup validators remain blocked before application; see [exact evidence](LOCAL_CANDIDATE_0.3.1_ACCEPTANCE.md). Experimental local mode, not published or production-qualified. No stable release or existing read-only container is changed. The Docker host is trusted and always retains unrestricted control of its own containers.

## Purpose and capability parity

| Capability | Native Ubuntu 24.04 VM / bare metal | Opt-in Docker writable lab |
|---|---|---|
| Systemd inventory, selected service actions, journal | Native agent | Same API and allowlist, only container services |
| UFW IPv4/IPv6 rules and activation | Native firewall | Same Safe Apply, only the private container firewall |
| Signed selected package installs | Host package manager | Container package manager |
| Confirmation and independent recovery | Persistent journal and host boot ID | Persistent container journal and PID1/network namespace boot identity |
| Local Linux accounts, groups, keys, sudo | Read-only in both | Read-only in both |
| Host-level firewall, Docker host/services, arbitrary commands/packages | Not product features | Never permitted |

The same admin/viewer roles, CSRF, fixed privileged protocol, validation and recovery apply. Scope differs intentionally: a container is not a VM; it cannot administer the host. Native VM acceptance and Docker acceptance are separate gates; physical-machine acceptance is not established by either one.

## Fresh disposable lab only

Prerequisites: local Docker Engine/Desktop with Linux x86_64 containers, bridge IPv6, private writable cgroup v2 with actual systemd PID1, default security profiles, private PID/IPC/network namespaces, no existing peers, Python 3.9+. The launcher checks the actual configuration via `docker inspect`; no remote daemon, daemon reconfiguration, host mounts/devices/socket, host networking, privileged mode, or loosened security profile. NET_ADMIN is needed for the private network namespace, SYS_ADMIN only for the private cgroup mount required by systemd. The latter is a powerful capability: only a disposable local lab on a trusted host, not a security sandbox for hostile workloads or a recommended production Docker deployment.

Download the exact unpublished candidate and verify its trusted SHA-256. Extract the launcher from that verified package, then use an unused loopback port (the launcher defaults to 5843, but preserve existing 5743/5843/5943 labs; example 6043 only if free):

```text
python launch-docker-writable.py --archive wallforge-v0.3.1-linux-x64.tar.gz --sha256 <verified-digest> --port 6043 --confirm-disposable
```

Choose the local administrator password. The launcher creates a unique disposable container, dedicated dual-stack network, root-owned attestation after host inspection, fresh install, and verifies TLS health from the local host. The UI is at https://127.0.0.1:5843; trust only the specific lab certificate after verifying it. The API binds to 0.0.0.0:5443 **inside** that private container; Docker publishes only host 127.0.0.1. The installer seeds the management allow rule before activation and never activates the firewall automatically. Ports 22, 5443 and 5444 are protected. Keep Docker console access as out-of-band recovery. Do not attach other network peers, change container runtime configuration or treat the attestation as proof against a malicious Docker host; the contract depends on a trusted launcher and host. If prerequisites fail, the launcher stops its new container and retains diagnostic resources, not the existing lab.

`--acceptance` runs the disposable test (nginx installation, lifecycle/boot/logs, IPv4/IPv6 rule CRUD, UFW toggle, exact rollback with API and agent stopped, container restart pre-UFW restore). It needs a fresh lab, and uses separate temporary fixture identities. This does not substitute for actual external IPv4/IPv6 ingress or browser acceptance. A failure is an open gate, not permission to weaken isolation. Linux hosted runner cgroup-mount failures before WallForge startup remain platform prerequisite failures.

The native installer still explicitly refuses containers. The original Docker preview stays read-only and fail-closed by default. See [security](SECURITY.md), [API](API.md), [#10](https://github.com/mehrdadbahrainy/wallforge/issues/10) and [#21](https://github.com/mehrdadbahrainy/wallforge/issues/21).
