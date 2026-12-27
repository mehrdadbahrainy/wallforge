# WallForge — current project brief (2026-12-27)

## Current implementation (v0.3.0 source)
Ubuntu service inventory and selected package/lifecycle management are added to Safe Apply. See [release notes](RELEASE_NOTES_v0.3.0.md), [EN](INSTALL_v0.3.0.en.md) / [FA](INSTALL_v0.3.0.fa.md) installation and [API](API.md). Publication and exact acceptance are authoritative on GitHub Releases. Historical project records below describe earlier states. Future roadmap/decisions are tracked in the owner's Drive workbook.


The original stable read-only release is [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0), published 2026-12-05 UTC (6 December Tehran). Release source `8bb2bcb967862976676439cd8edf02fa158d9dcd`. The native Ubuntu 24.04 x86_64 installer is read-only and uses a systemd service bound to localhost. It is not independently security audited; do not expose it directly on the Internet. v0.2.0 implements Safe Apply; check the authoritative [latest GitHub release](https://github.com/mehrdadbahrainy/wallforge/releases/latest) for publication and exact completed CI evidence. The v0.2 [scope, risks and test matrix](V0.2.0_VALIDATION.md), [English guide](INSTALL_v0.2.0.en.md) and [راهنمای فارسی](INSTALL_v0.2.0.fa.md) are version-specific. The existing Drive project tracker and dossier are synchronized.

Read-only UFW status/rules and local user/group inventory, PAM login, roles, admin-only bounded recent audit, Angular/ASP.NET Core. No host mutations. Main PR #5 merged an earlier release-branch head; reconciliation incorporates the actual release tag's native installer and version fixes. current v0.1.0 install guidance is [English](INSTALL.en.md) and [Persian](INSTALL.fa.md). Next milestone: v0.2.0 safe UFW rule editing, preview, confirm and timed host-side rollback; [roadmap](ROADMAP.md). Existing Drive project tracker is retained: https://docs.google.com/spreadsheets/d/1_dZtqxKAew9Jp87qDNp6bEAyCWZuDMVp6X0W7aCjt_w/edit .

## Verified release evidence (2026-12-05 UTC)

| Workflow on release source | Outcome |
| --- | --- |
| [Stable readiness coverage](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547662) | 5/5 jobs: API and frontend build/coverage/browser checks |
| [Stable readiness](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547654) | 2/2 jobs: isolated IPv4/IPv6 enforcement and audit |
| [Ubuntu reboot and UFW persistence](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547658) | 1/1 job |
| [Exact native candidate validation](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547655) | 3/3 jobs: package, Docker acceptance, native Ubuntu VM acceptance |

All 11 jobs above succeeded on `8bb2bcb967862976676439cd8edf02fa158d9dcd`. After merge, [main CI](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47575174217) also completed; these are historical executions, not tests rerun on 2026-12-27. The released binary archive SHA256 is `a7700c212fd3476c2a6fc29660463e23d6989c2d8526591d453659f798a79be6` (GitHub asset digest and release notes agree); the archive was renamed, not rebuilt. Native acceptance included exact archive verification, install/reinstall, real systemd startup and reboot, version health, PAM/admin/viewer UFW reads, audit visibility and live role revocation. Active IPv4/IPv6 enforcement was tested in disposable namespaces separately. API merged coverage at the release source: 299/299 lines (100%), tool-reported merged branches 100%; frontend component module: lines 100%, branches 86.79%, functions 100%, authored V8 ranges 44/44. These are measured scopes only; they do not establish exhaustive security or all-browser/host compatibility.

Open limitations: independent security review, production environment qualification, proxy-specific rate limiting, durable journal policy, additional-browser/real active-firewall visual acceptance are not proven by these runs. This version does not write firewall rules or accounts, support LDAP/AD, or automatically renew certificates. See [SECURITY.md](SECURITY.md).

---

## Historical records — superseded for current release status

The dated pre-release evidence below is preserved unmodified. Any statements that publication, installation, or CI were blocked apply only to that prior candidate, not the current stable release. Independent security review and other limitations remain as stated above.

# Current Docker validation milestone — 2026-11-27
UFW ACTIVE in existing Ubuntu Docker lab.83 final active-lab checks PASS: actual IPv4 filtering, active IPv4/IPv6 inventories, PAM policies, roles/API/security, UFW reload and API process restart/session/audit behavior. Final2 rules allow only5443/tcp for IPv4/IPv6; localhost-only Docker mapping unchanged. No host firewall/WSL/VM changes.
External IPv6 traffic, systemd/reboot/journald and fresh active-UFW visual browser acceptance remain BLOCKED; independent review pending. Prior RC1 archive remains immutable and lacks later SVG UI. Current status PRE-RELEASE ONLY. See current test report/checklist; earlier snapshot below is historical.

# WallForge — project brief
Updated2026-11-27. v0.1.0-rc.1 PRE-RELEASE PREPARED, unpublished; stable release blocked.

Read-only Ubuntu foundation: Angular UI, unprivileged ASP.NET Core API, native PAM verifier, admin/viewer OS groups, UFW/users inventory and bounded recent activity. Writes/Safe Apply remain future scope.

Approved original branding integrated. Production Linux x64 package built from `72950ccbcd520b75085aadfcbadd3d9ba19af92e` and installed in existing isolated Docker lab. 87 automated/package checks and13 current Chrome UI scenarios passed. Package-source CI all4 jobs passed. See TEST_REPORT_v0.1.0.md, CI_STATUS_v0.1.0.md, RELEASE_CHECKLIST_v0.1.0.md and SHA256SUMS.txt for exact evidence.

Remaining: independent security/PR review, approved real Ubuntu VM acceptance, additional current browsers and explicit stable publishing approval. No approved disposable VM. Docker PID1=docker-init; systemd runtime, service restart, real reboot/key continuity, durable journald, full PAM policy acceptance and active IPv4/IPv6 UFW inventory are BLOCKED. No WSL/VM/host firewall changes were made.
PR https://github.com/mehrdadbahrainy/wallforge/pull/2 remains draft; no main merge/tag/release.

## Existing management sheet
https://docs.google.com/spreadsheets/d/1_dZtqxKAew9Jp87qDNp6bEAyCWZuDMVp6X0W7aCjt_w/edit
Existing tracker retained in its original location; this document links to it instead of duplicating it.

## Collaboration rules
Git is source of truth for code; SharedSpace/WallForge contains coordinated status and test evidence. Never store passwords, tokens, private keys or session cookies here. Mark each result with date, source revision, actual execution and open limitations. Do not mark release complete without evidence/review/owner approval.
