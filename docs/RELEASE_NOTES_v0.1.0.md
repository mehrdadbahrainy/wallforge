# WallForge v0.1.0 — published release

The latest stable release is [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0), published 2026-12-05 UTC (6 December Tehran). Release source `8bb2bcb967862976676439cd8edf02fa158d9dcd`. The native Ubuntu 24.04 x86_64 installer is read-only and uses a systemd service bound to localhost. It is not independently security audited; do not expose it directly on the Internet. v0.2.0 is a separate development milestone.

## Download
- [Installer archive](https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/wallforge-v0.1.0-linux-x64.tar.gz)
- [SHA256SUMS.txt](https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/SHA256SUMS.txt)
- [Persian release guide](https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/INSTALL-v0.1.0.fa.md)
- [English installation](INSTALL.en.md)

Read-only UFW and local Linux users/groups inventory; PAM, local roles, Angular dashboard, admin-only bounded recent audit, unprivileged API and native systemd installation. No UFW/account editing, no default login, no live Internet exposure.

## Verified release evidence (2026-12-05 UTC)

| Workflow on release source | Outcome |
| --- | --- |
| [Stable readiness coverage](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547662) | 5/5 jobs: API and frontend build/coverage/browser checks |
| [Stable readiness](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547654) | 2/2 jobs: isolated IPv4/IPv6 enforcement and audit |
| [Ubuntu reboot and UFW persistence](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547658) | 1/1 job |
| [Exact native candidate validation](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547655) | 3/3 jobs: package, Docker acceptance, native Ubuntu VM acceptance |

All 11 jobs above succeeded on `8bb2bcb967862976676439cd8edf02fa158d9dcd`. After merge, [main CI](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47575174217) also completed; these are historical executions, not tests rerun on 2026-12-27. The released binary archive SHA256 is `a7700c212fd3476c2a6fc29660463e23d6989c2d8526591d453659f798a79be6` (GitHub asset digest and release notes agree); the archive was renamed, not rebuilt. Native acceptance included exact archive verification, install/reinstall, real systemd startup and reboot, version health, PAM/admin/viewer UFW reads, audit visibility and live role revocation. Active IPv4/IPv6 enforcement was tested in disposable namespaces separately. API merged coverage at the release source: 299/299 lines (100%), tool-reported merged branches 100%; frontend component module: lines 100%, branches 86.79%, functions 100%, authored V8 ranges 44/44. These are measured scopes only; they do not establish exhaustive security or all-browser/host compatibility.

Open limitations: independent security review, production environment qualification, proxy-specific rate limiting, durable journal policy, additional-browser/real active-firewall visual acceptance are not proven by these runs. This version does not write firewall rules or accounts, support LDAP/AD, or automatically renew certificates. See [SECURITY.md](SECURITY.md).

See [historical RC1 notes](RELEASE_NOTES_v0.1.0-rc.1.md) and [CHANGELOG](../CHANGELOG.md).
