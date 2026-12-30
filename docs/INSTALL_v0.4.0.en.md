# Install or upgrade WallForge v0.4.0

The native targets for this release are Ubuntu 22.04 LTS (Jammy, stock systemd 249) and Ubuntu 24.04 LTS (Noble), x86_64 with systemd. The one package is built on the older ABI and must pass both independent native gates before publication. The self-contained package needs sudo and network access to the configured authenticated Ubuntu repositories during installation; it does not require the .NET SDK or Node.js. WallForge binds to loopback HTTPS. Do not expose it directly on the Internet. This release has not undergone an independent security audit. Start on a recoverable virtual machine, with backups and independent console access; the existence of a release is not operational-production approval.

## Download and verify before installation

Only use the official [v0.4.0 release](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0) when it is actually public. Download all five assets into a fresh directory, verify the checksums, and compare the embedded source commit and version with the release's CI-GATES.json. **Do not run the installer if any check fails. Verify the GitHub-signed build provenance as well, if the GitHub CLI is available: `gh attestation verify wallforge-v0.4.0-linux-x64.tar.gz --repo mehrdadbahrainy/wallforge --signer-workflow mehrdadbahrainy/wallforge/.github/workflows/stable-candidate-artifact.yml --source-digest EXACT_RELEASE_MAIN_SHA --source-ref refs/heads/main --deny-self-hosted-runners` (replace the SHA with the exact value in CI-GATES.json).**

```bash
mkdir -p ~/wallforge-v0.4.0 && cd ~/wallforge-v0.4.0
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.4.0/wallforge-v0.4.0-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.4.0/SHA256SUMS.txt
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.4.0/INSTALL-v0.4.0.en.md
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.4.0/INSTALL-v0.4.0.fa.md
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.4.0/CI-GATES.json
sha256sum --check SHA256SUMS.txt
mkdir bundle && tar -xzf wallforge-v0.4.0-linux-x64.tar.gz -C bundle
cat bundle/SOURCE_COMMIT.txt bundle/VERSION.txt
```

Ensure the version is `0.4.0` and the source SHA exactly matches the release's main commit. Before upgrading, take a host snapshot/backup and verify recovery access. Ensure any prior pending firewall change has been resolved (`sudo test ! -e /var/lib/wallforge-agent/pending.json`). The installer refuses a pending changeset; don't remove the journal to force the upgrade. It does not enable UFW or create a login account, and the native upgrade preserves existing trust/account configuration. Native qualification includes fresh install and upgrade/reinstall on both supported versions, including preserved TLS and role groups. The preceding v0.3.15 is compatible with both; v0.3.14 was not qualified on Jammy. Do not install an older unsupported release as an intermediate step. There is no guaranteed automated cross-version downgrade.

```bash
sudo bash bundle/install-ubuntu.sh
```

`install-ubuntu.sh` is for native Ubuntu. `install.sh` is a separate disposable read-only Docker lab path, and the root-capable writable Docker experiment is separately guarded, not supported as an ordinary production Docker deployment. Do not use the latter to work around native prerequisites. Hosted writable/validation Docker startup can be blocked by cgroup restrictions before the application starts; see CI-GATES.json for exact results.

## UFW version qualification

The exact signed Ubuntu package versions qualified by this release are `0.36.1-4ubuntu0.1` on Jammy and `0.36.2-6` on Noble. Check `dpkg-query -W -f='${Version}\n' ufw` if available. A different or drifted version/config may remain read-only for typed features; do not downgrade or alter package sources to force qualification. VRRP rules are refused on Jammy (including existing unsupported lifecycle operations); Noble retains its qualified VRRP support. Static P5A0 paired stock template verification applies only when the exact files/version qualify. No ICMP/SCTP write support. The installer selects `libicu70`/`libssl3` on Jammy and `libicu74`/`libssl3t64` on Noble; do not manually substitute dependencies across releases.

## Access securely

Use an existing authorized human Linux account. Only add the appropriate account to `wallforge-admin` (administrative controls) or `wallforge-viewer` (read-only access). Never give root or broad sudo solely to use the panel.

```bash
sudo usermod -aG wallforge-admin YOUR_EXISTING_LOCAL_USER
sudo systemctl is-active wallforge-api.service wallforge-agent.service wallforge-recovery.timer
sudo systemctl is-enabled wallforge-boot-recovery.service
curl --fail --cacert /opt/wallforge/tls/localhost.crt https://127.0.0.1:5443/api/health
```

From a trusted workstation, use an existing SSH account:

```bash
ssh -N -L 127.0.0.1:5443:127.0.0.1:5443 USER@SERVER
```

Open `https://localhost:5443/`. Verify the certificate fingerprint through a separate trusted channel (`openssl x509 -in /opt/wallforge/tls/localhost.crt -noout -dates -fingerprint -sha256`). The initial certificate is valid for 90 days; a reinstall does not renew it automatically. Never disable TLS verification. The server uses Linux PAM, not a second password database. Sessions expire after 20 minutes of real inactivity with an 8-hour absolute cap; passive polling does not extend the session. A warning/Continue is available before idle expiry, but neither a session nor browser close replaces independent firewall recovery.

On Jammy, `systemctl show wallforge-api -p User` reports `root` for systemd sandbox setup only. A fixed root-owned `setpriv` launcher drops UID/GID and live capabilities before the API executes as `wallforge-api`; it retains the same sandbox restrictions. Verify the actual API MainPID identity, not just the configured unit user. The installer refuses unexpected systemd overrides or conflicting private-state ownership instead of removing them. Noble retains the existing unprivileged unit.

## Safe Apply and supported UFW scope

1. Establish independent console/recovery access and keep other firewall managers idle while a change is pending. Typed rule editing requires qualified active UFW. Engine enable/disable is a distinct Safe Apply action; existing disabled desired rules or unqualified protection can block the switch. No reset or arbitrary global default change.
2. Select the desired row or create a supported rule. Version-qualified host protocol and numeric TCP/UDP selectors require explicit family and networks; the available protocol and selector combinations are bounded. Host IN/OUT interface selectors bind actual existing interfaces. Routed/FORWARD requires an already correctly forwarding pair, stock reload configuration and protected management selectors. WallForge does not enable forwarding or change routes/sysctls/NAT/bridges. Native per-rule logging and bounded comments apply only to qualified host TCP/UDP; log/log-all obey vendor rate limiting. A2 application rules require a trusted native singleton host-IN profile and one explicit destination port. Active profile rules cannot coexist with active annotations or routed rules in this managed phase; incompatible disabled desired rules stay read-only. Unsupported and opaque rules are preserved, not reinterpreted.
3. Review the exact normalized rule, action, selector/bindings and target. Apply only after explicitly acknowledging recovery access. Verify intended connectivity from a separate intended connection, then confirm **before the 90-second deadline** only if safe. Otherwise choose Roll back now or allow independent recovery. Another admin can roll back; only the initiating authorized actor can confirm. Do not replay an interrupted mutation: reopen pending status, review the actual stored journal and use rollback if uncertain.
4. Agent restart and independent systemd recovery retain the durable preimage; reboot attempts restoration before UFW loads. If external unsupported drift prevents proof, the journal remains for local console remediation. Do not delete it or force an unqualified reload. No guarantee for disk/kernel failure or arbitrary external changes.

A1 installed application catalogue is read-only. D1 shows configured values and scoped managed status, **not effective policy**. P5A0 is a backend-only read-only static stock framework provenance endpoint for the qualified package; it does not provide a new panel or ICMP/SCTP writes. Application definitions, routing/NAT configuration, expanded ordering/LIMIT and arbitrary commands are not supported.

## Services and packages

Overview and Services show scoped host statistics and bounded inventory. Selected nginx controls are permitted only when management protection qualifies; SSH start/enable only; use Firewall Safe Apply for UFW. Other listed units are inventory-only. Selected service journals are admin-only and bounded; they may contain sensitive system output. Package discovery and reviewed single/selected/all-eligible signed APT plans require an authorized admin and explicit confirmation. Review exact requested/dependency changes and exclusions. Critical system, SSH, networking, package-manager and management packages remain protected; not all installed updates are eligible. No automatic repo refresh, arbitrary package-source/command, removal, downgrade, reinstall, unrestricted system-wide upgrades or automatic retry. APT maintainer scripts may change configuration/listeners and a failed or interrupted job may leave partial changes. Keep an independent backup and inspect local dpkg/APT state; there is no universal package rollback. Resolve broken dpkg state through separately authorized local maintenance.

## Local recovery and diagnostics

```bash
sudo systemctl status wallforge-agent.service wallforge-recovery.timer wallforge-api.service --no-pager
sudo journalctl -u wallforge-agent.service -u wallforge-recovery.service -u wallforge-boot-recovery.service --no-pager -n 100
sudo ufw status numbered
```

If the UI is unavailable and an existing unconfirmed firewall change must be reverted, an already authorized administrator at the local console may invoke `sudo /usr/bin/python3 -I /usr/local/libexec/wallforge-agent.py --recover-now`. This operates on the root-owned pending snapshot only. If recovery reports failure, preserve `/var/lib/wallforge-agent/pending.json` and inspect the journal; do not delete the file. Activity displays the latest bounded durable firewall audit summaries; complete root-owned logs remain local. Verify actual service, firewall and network status after recovery. Keep independent backup/console access and do not assume production safety from testing alone.

## Storage, installer progress and provenance

See [Storage 0.4.0](STORAGE_0.4.0.md). Installation displays phase start, completion and failures with elapsed time and a periodic heartbeat for slow APT operations. The health endpoint reports the version and embedded source commit (when available); “versioned build” does not guarantee publication or attestations. Verify the release archive and CI-GATES.json independently.
