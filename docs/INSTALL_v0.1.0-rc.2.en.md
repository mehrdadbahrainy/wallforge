# Historical RC2 Docker preview only

For current native installs use [INSTALL.en.md](INSTALL.en.md). Do not use this historical lab guide for a real host.

# WallForge RC2 — installation and operation

Released 2026-12-04: [v0.1.0-rc.2](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0-rc.2). Experimental read-only preview, Ubuntu 24.04 x86_64 Docker only. Do not run installer directly on a host or expose publicly. No SDK or Node required for the binary package.

## Download and verify
```bash
mkdir -p wallforge-rc2 && cd wallforge-rc2
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0-rc.2/wallforge-local-preview-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0-rc.2/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
mkdir bundle
tar -xzf wallforge-local-preview-linux-x64.tar.gz -C bundle
```
Expected archive SHA256: `593312bfd6e833501595eff0fec9494e753f50c99ec745df626a7b6a5a00364b`. Stop on mismatch.

## Install and start
On a disposable Linux Docker host with Docker installed, run:
```bash
docker run -d --name wallforge-rc2 --cap-add NET_ADMIN \
  -p 127.0.0.1:5443:5443 -v "$PWD/bundle:/bundle:ro" \
  ubuntu:24.04 sleep infinity
docker exec -it wallforge-rc2 bash /bundle/install.sh
docker exec -d wallforge-rc2 bash /opt/wallforge/start.sh
docker cp wallforge-rc2:/opt/wallforge/tls/localhost.crt ./localhost.crt
curl --cacert localhost.crt https://localhost:5443/api/health
```
Set a unique disposable password when prompted for wfadmin. Verify the local certificate and trust it only for the test browser/profile; open https://localhost:5443 and sign in as wfadmin. Never disable TLS verification. The certificate is self-signed, valid 14 days. The installer preserves existing wfadmin credentials on reinstall. Admin can view audit; viewer can view inventory only. Neither can modify UFW or users. Root is denied. To authorize another existing local non-system account inside the container use `docker exec wallforge-rc2 usermod -aG wallforge-viewer USERNAME`.

## Troubleshooting and rollback
Check `docker ps -a`, `docker exec wallforge-rc2 ufw status numbered`, and the HTTPS health command above. If startup fails, run the start script in foreground after stopping the existing service/container process. HTTP 429 means wait at least one minute before retrying login; do not weaken the limiter. 401 means verify credentials/group membership; 403 means insufficient role or HTTPS requirement. To stop: `docker stop wallforge-rc2`. To restart: `docker start wallforge-rc2` then `docker exec -d wallforge-rc2 bash /opt/wallforge/start.sh`. To remove the disposable installation: `docker rm -f wallforge-rc2` (destroys container-local state and keys; retain only necessary evidence securely). Remove the test certificate from the browser trust store. No host firewall changes are required.

## Verification and limitations
[Main CI run 93](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47364967856): all six jobs succeeded, including checksum verification, install/reinstall and exact artifact tests, followed by publication of the same archive. Source commit 6b46926046d9c98bcd58143a34ce3597a2b98500. Independent review, measured full coverage, external IPv6 traffic, actual systemd boot/reboot and durable journald remain unverified. In-memory audit resets on service restart. No production deployment, firewall editing, LDAP/AD or user management. Earlier lab evidence is historical, not a new RC2 test.

---

## Historical source-build guide (pre-release)

# WallForge v0.1.0 development installation (Ubuntu)

> **Developer preview only — not a public production release.** All host-affecting tests must use a disposable Ubuntu VM or a machine with out-of-band console access. This version is read-only and must never be opened directly to the public Internet.

## Requirements

- Ubuntu 24.04 LTS or another explicitly tested Ubuntu release
- .NET 10 SDK/runtime and Node.js 24, npm
- `ufw`, `sudo`, `libpam0g` available; `gcc` and `libpam0g-dev` required when building the helper
- A local non-root Ubuntu user with a password and UID >= 1000
- A **trusted HTTPS reverse proxy** on the same host, or run the API with a correctly configured HTTPS endpoint for local development

## Build

```bash
git clone https://github.com/mehrdadbahrainy/wallforge.git
cd wallforge
git checkout feature/v0.1.0-foundation

dotnet publish src/WallForge.Api/WallForge.Api.csproj -c Release -o ./out/api
cd frontend
npm install
npm run build
cd ..
mkdir -p out/api/wwwroot
cp -a frontend/dist/wallforge/browser/. out/api/wwwroot/
```

## Ubuntu identity and privileges

Create two **WallForge-specific Linux groups** and grant access only to accounts you intend to authorize:

```bash
sudo groupadd --system --force wallforge-admin
sudo groupadd --system --force wallforge-viewer
sudo usermod -aG wallforge-admin YOUR_UBUNTU_USERNAME
```

A member of `wallforge-admin` can view the audit view; `wallforge-viewer` has inventory-only access. **Neither role can modify host state in v0.1.0.** Linux root and system users are rejected by the application. Local memberships in `/etc/group` and local accounts in `/etc/passwd` are the only role/account inventory sources in v0.1.0. This does not support LDAP/AD identity in this release.

Install the PAM service used to authenticate a local Ubuntu username/password and check account status:

```bash
sudo install -o root -g root -m 0644 ops/pam.d/wallforge /etc/pam.d/wallforge
```

Build the minimal **native root-owned PAM verifier** and create the dedicated **unprivileged API** identity. The sudoers file permits exactly two fixed commands: the verifier with no arguments, and read-only UFW status:

```bash
sudo useradd --system --home-dir /var/lib/wallforge --shell /usr/sbin/nologin wallforge-api
sudo apt-get install -y gcc libpam0g-dev
gcc -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -o /tmp/wallforge-pam-auth src/WallForge.PamHelper/wallforge-pam-auth.c -lpam
sudo mkdir -p /usr/local/libexec
sudo install -o root -g root -m 0755 /tmp/wallforge-pam-auth /usr/local/libexec/wallforge-pam-auth
sudo install -o root -g root -m 0440 ops/sudoers.d/wallforge /etc/sudoers.d/wallforge
sudo visudo -cf /etc/sudoers.d/wallforge
```

The API never receives arbitrary shell/command arguments from clients. Its PAM verifier is exactly `/usr/bin/sudo -n /usr/local/libexec/wallforge-pam-auth` and receives credentials through a length-prefixed private stdin protocol, never argv. Its UFW inspection command is exactly:
`/usr/bin/sudo -n /usr/bin/timeout --signal=TERM --kill-after=1s 6s /usr/sbin/ufw status numbered`.

> PAM authentication is delegated to a narrowly scoped, root-owned native verifier. The API remains unprivileged. PAM configuration must still be tested using actual local Ubuntu accounts before calling this release ready. Do not weaken `/etc/shadow` permissions.

## Run behind trusted HTTPS

For a local developer experiment, run the API with a valid .NET developer certificate, e.g.:

```bash
ASPNETCORE_URLS=https://localhost:5443 dotnet out/api/WallForge.Api.dll
```

Visit `https://localhost:5443/` after trusting the development certificate. All cookies are `Secure`, `HttpOnly`, `SameSite=Strict`, and login/logout requests require an antiforgery token. Do not try to authenticate over plain HTTP.

For a systemd deployment, copy `out/api` to `/opt/wallforge/api`, install `ops/systemd/wallforge-api.service` to `/etc/systemd/system`, then put a trusted localhost reverse proxy with TLS in front of `http://127.0.0.1:5080`. Ensure it forwards `Host` and `X-Forwarded-Proto` from a **trusted loopback** proxy and restrict inbound access to your management VPN/network.

```bash
sudo mkdir -p /opt/wallforge
sudo cp -a out/api /opt/wallforge/api
sudo chown -R root:root /opt/wallforge/api
sudo install -o root -g root -m 0644 ops/systemd/wallforge-api.service /etc/systemd/system/wallforge-api.service
sudo systemctl daemon-reload
sudo systemctl enable --now wallforge-api
sudo journalctl -u wallforge-api -f
```

The systemd unit creates `/var/lib/wallforge` and persists cookie protection keys under `/var/lib/wallforge/keys`. Only the API identity must have write access. The unit cannot enable `NoNewPrivileges` while using restricted sudo for PAM and UFW status. This is a **v0.1 limitation requiring security review**; a dedicated host agent will replace the sudo inspection boundary when safe firewall writes are implemented.

## Verification (release blockers)

1. Run `dotnet run --project tests/WallForge.SmokeTests/WallForge.SmokeTests.csproj` and `cd frontend && npm run typecheck && npm run build`.
2. Test PAM password success/failure with a disposable non-root Ubuntu account.
3. Confirm root, expired/locked accounts, service users and non-members cannot log in.
4. Confirm admin and viewer can view their permitted routes, while viewers cannot view audit events.
5. Remove a user's WallForge group membership and confirm authorization is revoked on a subsequent request.
6. Check that all firewall/user endpoints are GET-only. Confirm no authenticated action changes UFW state.
7. Confirm HTTPS, CSRF, cookies, login rate limiting, restart behavior and UFW status on a real Ubuntu host.
8. Record test evidence in Google Drive project tracker and the release PR **before tagging**.

## Known limitations

- No write features, Safe Apply, account changes, sudo/SSH management or Docker exposure detection.
- No LDAP or AD directory account source. UFW output is presented as plain read-only lines.
- Audit UI shows a bounded **in-memory** event buffer; server logs are emitted to the host journal. Logging persistence depends on the host's journald configuration.
- A password lock imposed after sign-in may not revoke an existing short-lived session immediately; OS-group removal is rechecked on every authenticated request. Account lockout semantics require real PAM stack testing.
- HTTPS reverse proxy, PAM stack, sudoers and correct Linux group membership are local admin responsibilities. Do not expose WallForge outside a trusted management network.
