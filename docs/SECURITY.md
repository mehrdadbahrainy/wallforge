# WallForge — security model: v0.2 Safe Apply and historical v0.1 baseline

**Scope:** a single local Ubuntu host, read-only operations only. The v0.1.0 read-only release is published, but the service is not independently security audited. Untrusted or public network exposure is forbidden for this phase.


## v0.2 Safe Apply extension

This page retains the actual v0.1 read-only model. v0.2 adds a separate root-owned, local-UID-restricted Unix socket agent, durable host-side recovery and administrator mutation endpoints under explicit validation/confirmation. See [v0.2 threat boundaries, recovery ordering, test evidence requirements and residual risks](V0.2.0_VALIDATION.md). The existing narrow sudoers boundary is unchanged. No independent audit is claimed (tracked separately).

## Historical v0.1 trust boundaries (retained for baseline comparison)

1. Angular web UI: untrusted browser. No privileged direct operations. Never trust client role flags.
2. ASP.NET Core API: dedicated unprivileged Linux identity `wallforge-api`. Calls a narrowly scoped native PAM verifier over a fixed, argument-exact sudo rule. Only emits HTTP-only session cookies (no JWT/localStorage credentials).
3. Native root-owned verifier `/usr/local/libexec/wallforge-pam-auth` uses `libpam` and the PAM service `/etc/pam.d/wallforge`. Credentials are length-prefixed on stdin (not shell args). Only one hidden password prompt is implemented in this phase. PAM account-management checks are made after successful password verification.
4. Account and role inventory: only `/etc/passwd` and `/etc/group` local entries (not LDAP/NSS beyond those files). Users must have UID >= 1000 and be explicitly in `wallforge-admin` or `wallforge-viewer`; root is denied.
5. UFW inspector: another fixed, no-shell subprocess `sudo -n /usr/bin/timeout --signal=TERM --kill-after=1s 6s /usr/sbin/ufw status numbered`, controlled by exact argument-matched sudoers policy. The role cannot run any other sudo command. The command accepts no browser-provided arguments.
6. Journald: receives structured audit event names/actors, not passwords. Bounded UI audit buffer is ephemeral.

## Unpublished 0.3.9 session-only successor (#81)
The [session candidate](SESSION_IDLE_CANDIDATE.md) adds server-authoritative
bounded idle renewal with an unchanged 8-hour cap and no background extension.
The fixed argument-exact PAM helper checks active account/lock status on
protected requests without exposing hashes or adding sudo privileges. Observed
account lock or unauthorized role revokes the active lease; unavailable status
fails closed without falsely asserting lock. No browser-stored credentials,
refresh-token flow or public/production qualification is introduced. The
historical fixed-expiry notes below describe prior versions, not this draft.

## Historical v0.1 authentication/session invariants

- No independently stored passwords. PAM is authoritative on login.
- Root and service account sign-in denied regardless of password.
- Missing Linux group = no session, even if PAM accepts the account.
- Revalidate local group membership for **every** authenticated API operation.
- Cookie: Secure, HttpOnly, SameSite=Strict, absolute session expiry 20 minutes after login, no sliding renewal or refresh token. The client shows remaining time and warns during the last two minutes. Authenticated status checks every 15 seconds (and on relevant browser wake) do not extend the session. Expiry or an authenticated API returning 401 immediately clears protected client state and returns to login; an unavailable verification connection locks management until reverified; 403 means permission denied, not expiry. Cross-tab changes trigger verification without sharing credentials. A completed server operation is not undone by login expiry; unconfirmed firewall changes recover independently, and no mutation is retried automatically.
- All present POST routes (login and logout) require explicit antiforgery header.
- Login limited to five attempts per minute per remote IP. Avoid changing reverse-proxy forwarded-header trust without review.
- No host-state mutation endpoints. Role 'admin' in this release only expands read-only audit visibility.

## Historical v0.1 threats and remaining risks

- The two command-exact sudoers boundaries (PAM verifier and UFW read) still depend on setuid. As a consequence, `NoNewPrivileges` cannot be enabled on the API service. Revisit this as part of the dedicated privileged agent design. Never grant a wildcard sudoers command.
- User account state after a successful login is not re-authenticated on every request. Group revocation is immediate; password-lock changes require further integration tests and may not terminate an existing session until expiry.
- Default PAM configurations vary. MFA/multi-prompt PAM is not implemented; unsupported challenges must fail closed.
- The API receives a managed-string password, encodes it to a buffer for the PAM helper and zeros its byte buffer after use. The helper clears the password buffer. Managed request strings cannot be reliably erased from runtime memory. Passwords are never persisted or logged. Memory hygiene and PAM behavior require further review.
- Local `/etc/passwd`/`/etc/group` inventory omits LDAP accounts and may omit other NSS-resolved identities.
- UFW rules are observations, not an assertion that Docker-published ports are filtered.
- In-memory audit UI resets on restart. Systemd/journald retention must be configured separately.
- Secrets, TLS certificates, sudoers file and service identity must be provisioned safely by the host administrator.

## Security acceptance checklist (historical pre-release baseline)

For actual completed tests see [CI status](CI_STATUS_v0.1.0.md). Native Ubuntu install/reboot and isolated network tests passed; the independently reviewed and deployment-specific gates remain open. Checkboxes below are preserved from the pre-release planning baseline.

- [ ] Linux PAM login/expiry/lockout tested on supported Ubuntu releases
- [ ] Non-member, viewer, admin, root, system account matrix verified
- [ ] Per-request group revocation tested with active sessions
- [ ] Confirmed no write endpoint and no arbitrary command execution
- [ ] CSRF token, same-site cookies, HTTPS, login throttling smoke and abuse tests
- [ ] Rate limits observed behind the trusted proxy
- [ ] `sudo -l -U wallforge-api` confirms exactly the intended command
- [ ] Host UFW status read correctly on isolated test VM
- [ ] Persistent cookie key permissions and journal review verified
- [ ] Independent security review and release signoff completed

Vulnerability reports: please open a private security advisory rather than a public exploit issue.

## Stabilization review (2026-11-27)

The exact UFW sudo rule now includes root-owned GNU timeout (TERM at6s, KILL after1s), so a hung privileged reader is bounded even after client cancellation or API exit. Upgrade the root-owned sudoers file together with the API; the previous direct-UFW rule must be removed. No wildcard or extra timeout command is allowed. The PAM verifier still has an independent10-second alarm and bounded protocol; no change to the PAM trust boundary was made.

The service disables core dumps, uses umask0077, explicitly routes stdout/stderr to journal, and protects kernel configuration/modules/logs/control groups. NoNewPrivileges remains false because the two exact sudo operations require elevation. These unit settings received native Ubuntu 24.04 VM acceptance as described in CI status; that does not establish universal PAM/UFW compatibility.

The UI audit queue is intentionally memory-only. Journal persistence is a host policy: ensure persistent storage/retention and inspect records after restart and reboot on a disposable VM. Application log output alone does not prove journal durability. No host journald configuration is changed by the application.

## v0.3.0 service-management boundary
Only explicit local admins may invoke systemd inventory, selected journal, and lifecycle operations through the same UID-checked private socket. The root agent accepts fixed commands and a small service/package allowlist; nginx stop/restart/disable refuses configuration referencing the managed HTTPS port. SSH control is limited to start/enable; no generic root shell, package removal or arbitrary package names. Fixed package install tasks run under a dedicated root systemd template, using the host's configured APT signature trust, independent package lock and audit. Install can start services and change dependencies; no automatic APT rollback. UFW state toggles use the same persistent pending journal and independent recovery as rule changes, including `ufw.conf` preimage. Sensitive journal message patterns are heuristically masked, not a guarantee of complete redaction. Restrict panel to trusted administration paths, verify access out-of-band and do not claim independent security review.
Read-only inventory/journal operations do not hold the firewall recovery lock; a slow host read cannot block the independent rollback timer.
Native boot enable/disable uses a separate fixed root-owned oneshot helper limited to nginx enable/disable and SSH enable. Its writable paths are the systemd unit link directory and existing SysV rc directories; the firewall agent itself remains ProtectSystem=full.

## Docker lab inventory (development candidate, #10)
The explicit Docker lab mode uses only fixed unprivileged bounded local inventory reads. It never invokes the native mutation socket; service actions, journal access, persistent firewall audit and Safe Apply fail closed. Native installer guards remain unchanged. Docker mode is not production or host-management qualification. See [Docker lab limits](DOCKER_LAB_READONLY.md).

## Unreleased local APT catalogue (#19)
The admin-only catalogue executes only fixed unprivileged reads against configured local APT/dpkg metadata; no APT refresh, package download/install, network search, new sudo rule, root fallback or host socket. The literal query, cursor, results, index metadata, child process resource/CPU/time/output and concurrent/rate bounds are enforced. Missing, changed or invalid cache is reported without fabricating records. Candidate service relationships are not inferred. Existing native root-agent package allowlist and Docker read-only constraints remain unchanged. See [limits and help](APT_CATALOGUE.md).

### Candidate SSH socket-only verification (#40)

The root agent provisions only the fixed `/run/sshd` runtime directory when OpenSSH is installed. It opens the trusted root-owned, non-group/world-writable `/run` directory and child via directory descriptors with no symlink following; only a newly created child gets mode 0755, existing safe directories remain unchanged. Other paths, untrusted permissions/ownership, invalid configuration or incomplete effective SSH-port validation must fail closed. The actual `sshd -T` configured-port read and `ss` listener union continue unchanged, with 22/5443 and Docker 5444 protection. No SSH service start, host or unit permission changes, shell, or broader write scope. Actual socket-only stop/restart and malformed config/unsafe path rejection gates are in the disposable package acceptance.

### Unpublished package-transaction candidate
See [reviewed APT transaction constraints](APT_TRANSACTIONS.md). Package scripts can have irreversible effects; the candidate blocks protected dependency changes/removals/held versions, revalidates exact signed content under actual APT locks and reports partial/interrupted work without claiming rollback. Independent production qualification remains required.
