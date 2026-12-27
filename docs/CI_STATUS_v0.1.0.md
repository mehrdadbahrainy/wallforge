# WallForge v0.1.0 verification status (2026-12-27)

The latest stable release is [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0), published 2026-12-05 UTC (6 December Tehran). Release source `8bb2bcb967862976676439cd8edf02fa158d9dcd`. The native Ubuntu 24.04 x86_64 installer is read-only and uses a systemd service bound to localhost. It is not independently security audited; do not expose it directly on the Internet. v0.2.0 is a separate development milestone.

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

# Active-UFW test/evidence follow-up
New source tests cover explicit active inventory comparison and Docker-only PAM policies. Final CI for this evidence/test-only head is recorded after push in SharedSpace final handoff and PR #2. Prior application CI below is historical, not a new execution.

# SVG/header follow-up CI
The subsequent transparent SVG/responsive header change has a new development head. Its configured CI is verified in PR #2 and the SharedSpace final handoff after push. Earlier package-source CI below remains historical and is not relabeled as coverage of the new UI.

# WallForge CI status
Package-source commit `72950ccbcd520b75085aadfcbadd3d9ba19af92e`: all4 jobs PASS, run46014480577.
https://github.com/mehrdadbahrainy/wallforge/actions/runs/46014480577

Final documentation/test-runner head CI: verification pending in this file until observed; final result recorded in FINAL_ACCEPTANCE.fa.md and PR #2 to avoid a self-referential commit loop.
No independent review approval claimed. VM/runtime/reboot gates BLOCKED. Pre-release prepared, not published or stable.
