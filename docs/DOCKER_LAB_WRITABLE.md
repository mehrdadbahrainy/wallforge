# Isolated writable Docker lab — unpublished candidate (#21)

**Status:** current integrated experimental 0.3.8 P2A exact native and fresh Windows verified ([evidence](LOCAL_CANDIDATE_0.3.8.md)); previous 0.3.7 P1 native and fresh Windows verified and its superseded local lab retired after separately authorized verified replacement; previous integrated local 0.3.1 accepted in actual Windows Docker; corrected local 0.3.2 integrated candidate passed actual isolated Windows package transactions and #40; experimental 0.3.3 passed actual fresh exact local acceptance; 0.3.4 passed actual separately authorized fresh exact local acceptance; 0.3.5 passed separate exact rule lifecycle and modal qualification in fresh Windows/native; 0.3.6 P0 real packet/kernel/modal exact fresh Windows qualification passed; corrected native browser test rerun separate. No public/production qualification. The superseded local labs were retired only after verified replacement and separate authorization (0.3.5 correction: only old 0.3.4 and diagnostic 0.3.5 resources; no test-rule migration); no unrelated project, stable release or host configuration was changed. The Docker host is trusted and always retains unrestricted control of its own containers.

**Next unpublished candidates:** exact 0.3.9 P2A/session #87 and exact 0.3.10 P2B #92 have separately passed hosted native, strict and coverage. Fresh Windows acceptance remains outstanding while the owner's PC is offline; 0.3.8 remains the sole active lab. [Exact 0.3.10 qualification](P2B_INTEGRATED_CANDIDATE.md). No replacement before fresh actual Windows verification; no host route/sysctl/NAT changes by product.

## Purpose and capability parity

| Capability | Native Ubuntu 24.04 VM / bare metal | Opt-in Docker writable lab |
|---|---|---|
| Systemd inventory, selected service actions, journal | Native agent | Same API and allowlist, only container services |
| UFW IPv4/IPv6 rules and activation | Native firewall | Same Safe Apply, only the private container firewall |
| Reviewed signed package install/update + fixed selected initial install | Host package manager, guarded plans | Container package manager, same guarded plans |
| Confirmation and independent recovery | Persistent journal and host boot ID | Persistent container journal and PID1/network namespace boot identity |
| Local Linux accounts, groups, keys, sudo | Read-only in both | Read-only in both |
| Host-level firewall, Docker host/services, arbitrary commands/packages | Not product features | Never permitted |

The same admin/viewer roles, CSRF, fixed privileged protocol, validation and recovery apply. Scope differs intentionally: a container is not a VM; it cannot administer the host. Native VM acceptance and Docker acceptance are separate gates; physical-machine acceptance is not established by either one.

## Fresh disposable lab only

Use only a separately coordinated fresh exact artifact after runnable gates pass; don't overwrite the current accepted sample while it is active. 0.3.4 passed fresh installed tests, then only the superseded local-only 0.3.3 lab resources were removed. The same owner-approved cleanup policy applies to future verified replacements, never unrelated projects.

Prerequisites: local Docker Engine/Desktop with Linux x86_64 containers, bridge IPv6, private writable cgroup v2 with actual systemd PID1, default security profiles, private PID/IPC/network namespaces, no existing peers, Python 3.9+. The launcher checks the actual configuration via `docker inspect`; no remote daemon, daemon reconfiguration, host mounts/devices/socket, host networking, privileged mode, or loosened security profile. NET_ADMIN is needed for the private network namespace, SYS_ADMIN only for the private cgroup mount required by systemd. The latter is a powerful capability: only a disposable local lab on a trusted host, not a security sandbox for hostile workloads or a recommended production Docker deployment.

Download the exact unpublished candidate and verify its trusted SHA-256. Extract the launcher from that verified package, then use an unused loopback port (choose a fresh unused port; existing labs remain untouched):

```text
python launch-docker-writable.py --archive wallforge-v0.3.8-linux-x64.tar.gz --sha256 <verified-digest> --port <unused-loopback-port> --confirm-disposable
```

Choose the local administrator password. The launcher creates a unique disposable container, dedicated dual-stack network, root-owned attestation after host inspection, fresh install, and verifies TLS health from the local host. The UI is at https://127.0.0.1:<unused-loopback-port>; trust only the specific lab certificate after verifying it. The API binds to 0.0.0.0:5443 **inside** that private container; Docker publishes only host 127.0.0.1. The installer seeds the management allow rule before activation and never activates the firewall automatically. Ports 22, 5443 and 5444 are protected. Keep Docker console access as out-of-band recovery. Do not attach other network peers, change container runtime configuration or treat the attestation as proof against a malicious Docker host; the contract depends on a trusted launcher and host. If prerequisites fail, the launcher stops its new container and retains diagnostic resources, not the existing lab.

`--acceptance` runs the disposable test (nginx installation, lifecycle/boot/logs, IPv4/IPv6 rule CRUD, UFW toggle, exact rollback with API and agent stopped, container restart pre-UFW restore, signed package transaction fixture, protected/held exclusion, failure/interruption and audit). It needs a fresh lab, and uses separate temporary fixture identities. This does not substitute for actual external IPv4/IPv6 ingress or browser acceptance. The 0.3.8 fresh Windows lab separately passed real Chromium and two isolated nested peers: IPv4/IPv6 TCP/UDP inbound correct/wrong-link/adjacent behavior with reversed-interface positive proofs; outbound scoped source/destination selectors with matching deny and adjacent/wrong-link allows; 12 exact rollback workflows, two protected rejects, zero confirm/replay, and cleanup. The peers were removed and exact UFW state retained. See [exact acceptance](LOCAL_CANDIDATE_0.3.8.md). A failure is an open gate, not permission to weaken isolation. Linux hosted runner cgroup-mount failures before WallForge startup remain platform prerequisite failures.

The acceptance additionally verifies real OpenSSH fixed initial install via persistent journal and exact fresh dependency versions; socket-only stop and a second container restart must allow protected UFW previews/apply/rollback while refusing invalid SSH config or untrusted runtime path. This is #40, a real regression discovered on the first 0.3.2 lab; only a fresh exact corrected artifact can qualify. The native installer still explicitly refuses containers. The original Docker preview stays read-only and fail-closed by default. See [security](SECURITY.md), [API](API.md), [#10](https://github.com/mehrdadbahrainy/wallforge/issues/10) and [#21](https://github.com/mehrdadbahrainy/wallforge/issues/21).
