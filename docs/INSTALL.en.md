> Current unpublished 0.3.8 experimental P2A host direction/interface candidate: [qualification checklist](LOCAL_CANDIDATE_0.3.8.md). Actual native and fresh isolated Windows acceptance passed (21/24 CI; hosted cgroup startup and historical baseline failures disclosed). Previous local 0.3.7 was retired only after verified replacement; public stable v0.3.0, no operational qualification. Verify the [exact evidence and trusted digests](LOCAL_CANDIDATE_0.3.8.md).

> Historical unpublished 0.3.7 experimental P1 numeric selectors: [qualification checklist](LOCAL_CANDIDATE_0.3.7.md). Actual isolated Windows and native verified; prior 0.3.6 was preserved during validation, and 0.3.7 local lab was later retired after verified 0.3.8 replacement. Public stable v0.3.0, no operational qualification.

> Current unpublished experimental local 0.3.6 P0 protocol candidate: [installation and qualification checklist](LOCAL_CANDIDATE_0.3.6.md). Exact 0.3.6 verified locally in fresh isolated Windows, previous accepted 0.3.5 unchanged during testing and retired after verified replacement. Corrected native browser test-only rerun separate. Public stable v0.3.0; no production qualification.
> Latest published installation guide: [v0.3.0](INSTALL_v0.3.0.en.md).

# WallForge v0.1.0 — native Ubuntu installation

This version-specific read-only guide applies to released [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0), published 2026-12-05 UTC (6 December Tehran). Release source `8bb2bcb967862976676439cd8edf02fa158d9dcd`. The native Ubuntu 24.04 x86_64 installer is read-only and uses a systemd service bound to localhost. It is not independently security audited; do not expose it directly on the Internet. For [v0.2.0 Safe Apply installation](INSTALL_v0.2.0.en.md), first confirm its publication in [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest). This v0.1.0 guide remains available for the immutable previous package.

## Requirements and installation
Ubuntu 24.04 LTS x86_64, systemd as PID 1 (not Docker), sudo and Internet access for apt packages, a local non-system account with password. No .NET SDK or Node.js required. First use a recoverable VM with console access. Download the installer bundle, not GitHub source archives.

```bash
mkdir -p ~/wallforge-v0.1.0
cd ~/wallforge-v0.1.0
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/wallforge-v0.1.0-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/SHA256SUMS.txt
sha256sum --check SHA256SUMS.txt && \
mkdir bundle && \
tar -xzf wallforge-v0.1.0-linux-x64.tar.gz -C bundle && \
test "$(cat bundle/SOURCE_COMMIT.txt)" = '8bb2bcb967862976676439cd8edf02fa158d9dcd' && \
sudo bash bundle/install-ubuntu.sh
```

Expected SHA256: `a7700c212fd3476c2a6fc29660463e23d6989c2d8526591d453659f798a79be6`. Stop on any mismatch. Use `install-ubuntu.sh`; the separate `install.sh` is for the disposable Docker lab only.

The installer creates the dedicated noninteractive service identity and WallForge groups, installs PAM and restricted sudoers files, activates systemd, and stores app files under `/opt/wallforge/api`, session keys under `/var/lib/wallforge/keys`. It does not create an interactive account/password or change UFW rules.

## Login and health
Replace YOUR_USERNAME with an existing local human user, UID >=1000. Use only one appropriate group: the example grants admin; use `wallforge-viewer` for inventory-only access.

```bash
id YOUR_USERNAME
sudo usermod -aG wallforge-admin YOUR_USERNAME
sudo systemctl is-enabled wallforge-api.service
sudo systemctl is-active wallforge-api.service
curl --fail --show-error --cacert /opt/wallforge/tls/localhost.crt \
  https://127.0.0.1:5443/api/health
```

Health must report status ok and version 0.1.0. Open https://localhost:5443/ on the server. No default credentials; local Linux PAM checks apply; root/system users denied. Admin sees recent audit, viewer cannot; both read inventory only. Group removal revokes access on the next authenticated request.

## TLS and remote access
The listener is 127.0.0.1:5443. Initial self-signed localhost/127.0.0.1 certificate is valid 90 days, preserved on reinstall and not automatically renewed. Verify the SHA256 fingerprint via a trusted channel before trusting the public certificate in the intended browser; never disable TLS checking or copy the private key.

```bash
openssl x509 -in /opt/wallforge/tls/localhost.crt -noout -subject -dates -fingerprint -sha256
```

To use a workstation, if SSH is already available, keep an SSH tunnel open:

```bash
ssh -N -L 127.0.0.1:5443:127.0.0.1:5443 YOUR_SSH_USER@SERVER
```

Open https://localhost:5443 locally; retrieve the public certificate over trusted SSH and compare fingerprint. Never expose 5443 publicly.

## Troubleshooting and operations

```bash
sudo systemctl status wallforge-api.service --no-pager
sudo journalctl -u wallforge-api.service -n 100 --no-pager
sudo visudo -cf /etc/sudoers.d/wallforge
sudo ufw status numbered
sudo systemctl restart wallforge-api.service
```

401: check local account/password/group. 403 for viewer audit is expected. 429: wait at least one minute; do not weaken the limiter. TLS errors: check name, expiry and trust. Re-running the same verified installer reinstalls and restarts the service, with temporary interruption; this is not cross-version rollback. Stop/disable with `sudo systemctl disable --now wallforge-api.service` (files and state remain). Plan backups and removal separately. Recent audit is memory-only; journal retention depends on the host.

See [release verification and limitations](CI_STATUS_v0.1.0.md) and [complete Persian guide asset](https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/INSTALL-v0.1.0.fa.md). Historical [RC2 Docker guide](INSTALL_v0.1.0-rc.2.en.md) is not current installation guidance.

For the **unpublished** isolated writable Docker candidate and its prerequisites, read [Docker lab contract](DOCKER_LAB_WRITABLE.md). The native installer still refuses containers.
