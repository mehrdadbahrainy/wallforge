# Install or upgrade WallForge v0.3.0

The supported native target is Ubuntu 24.04 LTS x86_64 with systemd. The self-contained package requires apt Internet access and sudo, but no .NET SDK or Node installation. Use a recoverable VM first; keep console or another out-of-band management path. Do not expose WallForge directly to the Internet. This guide applies only to the published [v0.3.0 release](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.0); if that page is unavailable, the candidate has not been published.

```bash
mkdir -p ~/wallforge-v0.3.0 && cd ~/wallforge-v0.3.0
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/wallforge-v0.3.0-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/SHA256SUMS.txt
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/INSTALL-v0.3.0.en.md
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/INSTALL-v0.3.0.fa.md
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/CI-GATES.json
sha256sum --check SHA256SUMS.txt
mkdir bundle && tar -xzf wallforge-v0.3.0-linux-x64.tar.gz -C bundle
cat bundle/SOURCE_COMMIT.txt bundle/VERSION.txt
sudo bash bundle/install-ubuntu.sh
```

Stop on any checksum mismatch. Compare the source SHA with the GitHub release provenance and version `0.3.0`. `install-ubuntu.sh` is the native installer; `install.sh` is for the disposable read-only Docker lab. Reinstall/upgrade refuses a pending changeset; cancel or wait for rollback before re-running. Upgrade from 0.1.0 or 0.2.0 preserves local TLS, session keys and account configuration. The installer does not enable UFW or create interactive users. Do not downgrade while a rollback is pending: from console ensure `sudo test ! -e /var/lib/wallforge-agent/pending.json` and restore your known firewall state first. No automated cross-version downgrade guarantee.

```bash
sudo usermod -aG wallforge-admin YOUR_EXISTING_LOCAL_USER
# or wallforge-viewer for read-only access
sudo systemctl is-active wallforge-api.service wallforge-agent.service wallforge-recovery.timer
sudo systemctl is-enabled wallforge-boot-recovery.service
curl --fail --cacert /opt/wallforge/tls/localhost.crt https://127.0.0.1:5443/api/health
```

Use a trusted workstation's SSH tunnel if available: `ssh -N -L 127.0.0.1:5443:127.0.0.1:5443 USER@SERVER`. Open `https://localhost:5443/`. Verify the SHA256 certificate fingerprint over a trusted path (`openssl x509 -in /opt/wallforge/tls/localhost.crt -noout -dates -fingerprint -sha256`). Certificate valid initially for 90 days; preserved on reinstall, no automatic renewal. Never disable verification. Only existing human local PAM accounts in the appropriate WallForge group can sign in.

## Safe Apply operation

1. Establish recovery access. Rule editing requires active UFW; to enable/disable UFW use the separate state operation under Safe Apply. WallForge does not reset UFW or alter global defaults. Keep other firewall managers and manual UFW changes idle during a pending changeset.
2. In Firewall, choose create/replace/delete or enable/disable. For a rule specify one IP family, action, TCP/UDP, source/destination CIDRs, port or range. Only simple inbound numbered rules are editable. Named application, routed, outbound, interface-specific, commented or unsupported rules are preserved. WallForge rejects control ports and overlaps among supported rules. Existing unsupported rules may affect matching behavior; inspect original policy.
3. Preview exact proposed change; check the current rule/target and acknowledge recovery access. Apply with rollback, then test access from a separate intended connection. Confirm before the 90-second deadline only if verified. Otherwise choose Roll back now or allow the timer to restore the previous snapshot. Another administrator may cancel a pending change; only its initiating administrator may confirm it.
4. Check pending status following any interrupted response. Agent restart immediately restores unconfirmed work; timer runs independently every five seconds; reboot restoration is attempted before UFW loads. Do not treat local HTTP success as proof of external connectivity. A manual change during the window can be overwritten by rollback; journal is retained on recovery failure for local remediation.

The Activity page includes the latest 100 durable firewall audit summaries; complete bounded root-only JSONL segments are under `/var/lib/wallforge-agent/`. History persists across restart/reboot, subject to disk availability and bounded rotation.

## Local recovery and operational checks

```bash
sudo systemctl status wallforge-agent.service wallforge-recovery.timer wallforge-api.service --no-pager
sudo journalctl -u wallforge-agent.service -u wallforge-recovery.service -u wallforge-boot-recovery.service --no-pager -n 100
sudo ufw status numbered
```

If unconfirmed changes must be reverted immediately and the UI is unavailable, use your already-authorized **local console** and execute the installed constrained recovery helper: `sudo /usr/bin/python3 -I /usr/local/libexec/wallforge-agent.py --recover-now`. This restores only an existing root-owned pending snapshot; if the recovery reports failure, preserve `/var/lib/wallforge-agent/pending.json` (root-only) and inspect the journal. Do not delete the journal or enable arbitrary sudo. If the machine or kernel cannot reload UFW, use your existing host backup and runbook with an authorized administrator. No guarantee of recovery from disk damage, kernel failure or arbitrary external firewall mutation.

## Service administration
Sign in as an authorized administrator and open Services. Refresh lists systemd units with load/runtime/boot state and selected APT packages with installed/candidate version. Only nginx supports start/stop/restart/boot enable/disable (disruptive nginx operations are refused if its config references the WallForge management port); SSH start/enable only; use Firewall Safe Apply for UFW engine state. Other units are inventory-only. Journal for UFW, nginx and SSH is restricted to administrators and last 50 bounded entries; common secrets are masked but logs may still contain sensitive data. Selected packages (ufw, openssh-server, nginx) can be installed from the host’s configured signed repositories after explicit acknowledgment. Package installation is asynchronous and may start network listeners or apply dependency changes; verify package/active state after refresh. No removals, arbitrary shell, arbitrary package names, or unqualified rollback claim. Local recovery required for package manager failures. Use `systemctl status wallforge-install@nginx.service` on the host if installation fails.
