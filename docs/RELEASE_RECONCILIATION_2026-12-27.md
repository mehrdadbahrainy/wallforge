# WallForge v0.1.0 release/documentation reconciliation

Date: 2026-12-27. Scope: repository and Google Drive planning records, not a new binary release. No new application features or changes to published tags/assets. Main was missing five files/updates that were already present in the published tag; this reconciliation brings that exact source and native validation into main.

The latest stable release is [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0), published 2026-12-05 UTC (6 December Tehran). Release source `8bb2bcb967862976676439cd8edf02fa158d9dcd`. The native Ubuntu 24.04 x86_64 installer is read-only and uses a systemd service bound to localhost. It is not independently security audited; do not expose it directly on the Internet. v0.2.0 is a separate development milestone.

## Changes
- Incorporated the actual release tag as a second parent: native installer `ops/ubuntu/install.sh`, native systemd service `ops/ubuntu/wallforge-api.service`, native validation workflow, and the 0.1.0 health/assembly version updates. All five are taken exactly from the published tag (no new logic). PR #5 had merged an earlier release-branch head; source and release are now aligned.
- README points at the stable release and native installer; both installation guides now use stable download, hash, and native systemd steps. RC2 Docker lab guides preserved separately.
- CHANGELOG, ROADMAP, PROJECT, CI status, release notes, issues, checklist, test and branding documentation distinguish verified stable evidence from historical development/RC records. Security scope explicitly still unaudited.
- Removed the hardcoded legacy RC2 publishing job from ordinary main CI. The other API, Angular, Linux integration, package build and Docker artifact validation jobs remain. Workflow-wide permissions remain read-only; no publication is triggered by documentation sync.
- The Drive tracker is to record release evidence, remaining risks, next version and this reconciliation. Existing historical entries retained. Open future roadmap: v0.2.0 safe UFW mutation and independent rollback, subject to VM/security acceptance; no v0.2.0 release asserted here.

## Verified release evidence (2026-12-05 UTC)

| Workflow on release source | Outcome |
| --- | --- |
| [Stable readiness coverage](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547662) | 5/5 jobs: API and frontend build/coverage/browser checks |
| [Stable readiness](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547654) | 2/2 jobs: isolated IPv4/IPv6 enforcement and audit |
| [Ubuntu reboot and UFW persistence](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547658) | 1/1 job |
| [Exact native candidate validation](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547655) | 3/3 jobs: package, Docker acceptance, native Ubuntu VM acceptance |

All 11 jobs above succeeded on `8bb2bcb967862976676439cd8edf02fa158d9dcd`. After merge, [main CI](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47575174217) also completed; these are historical executions, not tests rerun on 2026-12-27. The released binary archive SHA256 is `a7700c212fd3476c2a6fc29660463e23d6989c2d8526591d453659f798a79be6` (GitHub asset digest and release notes agree); the archive was renamed, not rebuilt. Native acceptance included exact archive verification, install/reinstall, real systemd startup and reboot, version health, PAM/admin/viewer UFW reads, audit visibility and live role revocation. Active IPv4/IPv6 enforcement was tested in disposable namespaces separately. API merged coverage at the release source: 299/299 lines (100%), tool-reported merged branches 100%; frontend component module: lines 100%, branches 86.79%, functions 100%, authored V8 ranges 44/44. These are measured scopes only; they do not establish exhaustive security or all-browser/host compatibility.

Open limitations: independent security review, production environment qualification, proxy-specific rate limiting, durable journal policy, additional-browser/real active-firewall visual acceptance are not proven by these runs. This version does not write firewall rules or accounts, support LDAP/AD, or automatically renew certificates. See [SECURITY.md](SECURITY.md).

GitHub release asset IDs at reconciliation: installer 841101026 (digest above), SHA256SUMS 841124795, Persian guide 841124785. Prior RC assets/tags preserved.

## Current dependency audit regression

Fresh reconciliation CI exposed newer npm advisories in the existing frontend development/build lockfile: css-what 8.0.0 (moderate, GHSA-4x64-245j-54h4, GHSA-2xp8-p559-r942, GHSA-9j36-46c5-8qff) and domutils 4.0.2 (high, GHSA-42h4-gpjh-8xhf and GHSA-67qx-9g9r-35qr, plus moderate findings). Updated compatible lockfile versions with npm audit fix (no force): css-what 8.1.0, domutils 4.1.2, dom-serializer 3.2.0 and nested entities 9.0.0; frontend package version aligned to 0.1.0. Existing release archive was not rebuilt or altered. These are tooling dependencies; no claim that an exploitable runtime flaw was reproduced. Fresh CI must verify the corrected source before merge; audit gates remain unchanged.
