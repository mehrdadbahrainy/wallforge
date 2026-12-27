# WallForge v0.2.0 — Safe Apply

Native Ubuntu 24.04 LTS x86_64. This release adds constrained UFW inbound rule management: create, replace and delete numbered TCP/UDP rules for IPv4/IPv6 with explicit CIDRs and ports/ranges. It never enables/disables/resets UFW, changes defaults, edits arbitrary UFW config, or manages users, SSH keys or sudo policies.

## Safe Apply

- Admin-only preview, explicit application, and separate confirmation; viewer remains read-only. Fresh Linux group and root-side local account-state checks, HTTPS, CSRF, fixed Unix socket peer identity, strict request schemas and structured arguments.
- Protected SSH/listening management ports, existing rule identity check, conflict detection among supported rules, reject unmanaged rule edits and concurrent/stale changes. An administrator must maintain and verify a recovery channel. No claim that all lockout paths can be prevented.
- A durable root-owned pre-image of UFW rule files is saved before mutation. Unconfirmed change is restored after 90 seconds; independently scheduled systemd recovery survives browser/API/agent shutdown. A boot recovery unit restores pre-image files before UFW loads and the agent verifies live state before clearing the journal.
- Root-owned bounded fsynced audit history and structured journal record actor, change ID, before/after, confirmation and rollback outcome; administrator history survives API/agent restart and reboot. Recent generic API activity remains memory-only.

## Installation and verification

Use the native installer archive (not GitHub source archives), verify SHA256SUMS.txt, then follow the attached English or Persian guide. The installer upgrades the previous native version without creating accounts, changing firewall state, or renewing TLS certificates. Initial certificate remains self-signed and local-only; verify the fingerprint before trusting it.

The supported scope is basic inbound TCP/UDP rules only. Externally annotated, named application, routed, outbound, interface-specific and other unsupported rules are preserved but not editable. The host must already have active UFW and exclusive configuration ownership during a pending change. The release does not provide an independent security audit or universal compatibility guarantee. Browser memory and native process-memory tests are regression checks within recorded workloads, not proof that no memory leak can ever occur.
