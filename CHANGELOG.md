# Changelog

## [v0.4.0 — released 2026-12-31 UTC](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0)

### Added
- Read-only Storage page and Overview summary: attached disks and partitions, logical volumes, root and supported mounted filesystems with per-filesystem total/used/available capacity; attached/unmounted inventory shown separately without fabricated usage, distinct unsupported/unknown capacity, no misleading aggregate or disk mutation.

### Changed
- Installer phase progress and failure messages, elapsed status and bounded final service/pinned HTTPS package-identity verification. No change to protected SSH/UFW handling. No new disk-management mutation; installer still writes required package files. Use the exact official signed package.

### Qualification and known limitations
- Native Ubuntu 22.04 and 24.04 LTS x86_64/systemd fresh installed acceptance, Storage/browser, upgrade from public v0.3.15 and package transaction gates passed for exact source `ea507b3759ad1fd4d893611b9b33390392a0a7cc`. [Candidate evidence](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52868924601); [verified publication](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52988975771). Archive SHA256 `c80a2f65aeb6743b716ff1b19ecc1952db376a5b916ac870cbd6f7a5141f7747`.
- Two Docker systemd jobs failed before application start on hosted read-only cgroup remount; neither is a pass. Native qualification does not imply Docker parity, production qualification or independent security audit. No ICMP/SCTP, routing, disk format/mount/resize/repair or deletion capability added.
- Earlier candidate entries below are historical records; their release-state labels describe those checkpoints, not the current release.

## [Proposed consolidated v0.3.14 — unpublished, exact final qualification pending]

- Includes all previously integrated service/package/overview and firewall P0/P1/P2A/P2B/P2C/A1/D1/A2 work, server-authoritative idle session and recovery controls. Native A2/preceding combined exact #108 passed its full hosted installed acceptance and both strict comparison arms.
- P5A0 adds only fixed admin read-only stock UFW framework provenance, 102 immutable package-derived typed rows when qualified. No new UI, effective-policy inspection, framework/ICMP/SCTP writes, routing/NAT/sysctl configuration or rule-order expansion.
- Exact final merged source must pass all prior mandatory native/browser/resource/security/coverage gates plus installed P5A0 provenance, RBAC/no-write and pending-state proof. No public release or production qualification yet. [Consolidated scope and gates](docs/RELEASE_CANDIDATE_v0.3.14.md).

## [Development — provisional unpublished experimental 0.3.14 A2 integration]

- Narrow native singleton destination application rule: exact trusted A1 profile name/source/definition/catalogue digests, one TCP/UDP port, explicit same-family networks, host IN any interface, typed action and exact native tag/tuple/order/recovery. No definition writes, application update/default/add-new, raw command or expanded selectors.
- A2 and active P2C annotations / P2B routed rule modes mutually exclusive in this phase. Opposite inactive desired records preserved read-only; unsafe mixed preview, direct external persisted/live-only drift and old afterimage confirmation fail closed with durable preimage and sticky journal until exact console remediation. Existing ordinary host guards, prior modes and recovery gates preserved. A2 UI requires exact current typed review presentation before confirm; auth/guards/rollback remain eager.
- Mandatory actual installed A2 browser and backend packet/selector/desired/file/live rollback, cross profile/annotation and route incompatibility, sticky recovery, old cookie rejection and fresh PAM on API restart, all earlier native and true20-minute session/strict/resource/coverage/300kB gates unchanged. Provisional source-only, predecessor/combined native and Windows qualification pending. [Scope and gates](docs/UFW_A2_INTEGRATED_CANDIDATE.md).

## [Development — provisional unpublished experimental 0.3.13 D1 integration]

- D1 bounded typed read-only UFW status details: trusted configured enable/IPv6/logging/default policies/built-in management and separate UFW-reported managed chain presence; effective policy not inspected. Admin fixed no-query GET, no arbitrary command, raw output, profile/rule/default or other settings writes. UI stale snapshot, cooldown, cancellation and pending config-only.
- Mandatory actual installed D1 native backend + browser active/inactive/pending phases, exact config/rule/live/module/journal preimages; inactive private source-scoped relay without UFW write, pending relay before independent rollback journal. All earlier phase/session/recovery/packet/strict-resource/300kB/coverage gates unchanged.
- Provisional source-only candidate; predecessor exact qualifications and combined native/Windows pending, no release/deploy/install or production. [Scope and gates](docs/UFW_D1_INTEGRATED_CANDIDATE.md).

## [Development — provisional unpublished experimental 0.3.12 A1 integration]

- Combine reviewed A1 read-only backend #95 and UI #98 with preceding exact #96 P2C candidate and latest reviewed session gate. Admin only, fixed no-query GET, bounded trusted installed profile definition/source verification and explicit numeric ports; no A2/profile/rule writes, own source edits, NSS changes or default changes. UI lazy on-demand, verifies deployment-specific protection including writable Docker5444, fails closed contradictory trust metadata, cancels stale reads. Mandatory actual installed A1 browser under controlled native fixture, qualified and unqualified/malformed and pending journal no-write proof, admin/viewer roles; previous P0/P1/P2A/B/C, session genuine 20-minute, route/annotation peer packet, strict resource and other native gates unchanged. Combined native/Windows qualification pending; no public/production claim. [Scope and gates](docs/UFW_A1_INTEGRATED_CANDIDATE.md).

## [Development — provisional unpublished experimental 0.3.11 P2C integration]

- Combine exact reviewed P2C backend #90 and UI #93, latest session correction, and prior P2A/P2B candidate. Only bounded native host TCP/UDP per-rule log/none/log-all and validated NFC comment metadata; explicit canonical review, storage-proof marker before annotated dispatch, recovery-only on inconsistent or lost journal proof without replay. Stock active UFW and exact persisted/live owned host/logging chain proof, independent rollback, sticky recovery for comment-only external drift. Full prior native route, session, resource, browser and rollback gates retained; mandatory installed P2C native browser under the actual disposable peer fixture added. Exact combined native/strict-resource/Windows qualification pending; no public/production claim. [Scope and gates](docs/P2C_INTEGRATED_CANDIDATE.md).

## [Development — provisional unpublished experimental 0.3.10 P2B integration]

- Combine reviewed backend #83 and UI #88 for typed routed/FORWARD selectors, exact existing forwarding-enabled ingress/egress pair and ifindices, explicit non-overlapping IPv4/IPv6 networks, both bounded TCP/UDP management-safe selectors, strict stock reload policy and ordered live FORWARD pre/postimages, independent exact durable and live rollback, direct live-only drift refusal, and explicit modal lifecycle. No app sysctl/default route/bridge/NAT modifications. Existing 0.3.8 P2A and #81 session/CSRF/revocation changes retained. Mandatory actual native browser + packet tests exercise the same disposable peer topology alongside all previous gates. **Not qualified**: latest 0.3.9 exact resource correction and reviewed native idle-test successor incorporated; preceding exact full native qualification ongoing and combined strict/native/Windows acceptance still mandatory. No release, current Windows replacement or production action. [Scope and gates](docs/P2B_INTEGRATED_CANDIDATE.md).

## [Development — unpublished experimental 0.3.9 P2A and session candidate]

- Session improvement #81: server-authoritative 20-minute idle renewal, explicit Continue above an open action dialog, 8-hour absolute cap, bounded trusted input, no passive extension, account lock/revocation, CSRF, cross-tab authoritative verification and independent rollback. Includes accepted 0.3.8 P2A; combined qualification pending. [Scope and gates](docs/SESSION_IDLE_CANDIDATE.md).

## [Locally and natively verified — unpublished experimental 0.3.8 P2A host direction and interface]

- Integrated typed host inbound/outbound and exact existing interface (#75). Qualify UFW version and actual ifindex through inventory/preview/apply/confirm, typed selectors and exact generated user-input/user-output body/kernel. Outbound explicit TCP/UDP with both bounded source/destination selectors excluding all protected ports on both sides; broad/unknown/route unsupported, old inbound any-interface canonical, exact dual recovery. Mandatory installed native P0/P1/P2A browser, bounded read-only GET after rendered pending (no POST replay), original strict resource/role/package/reboot gates. Actual native P0/P1/P2A browser, IPv4/IPv6 packet/kernel, independent timer/reboot, and fresh isolated Windows 12 real packet rollback workflows, signed package/service and scope-specific UI tests passed. Exact CI 21/24: two hosted cgroup startup failures before the product and historical baseline comparator red; candidate independent strict 3/3 passed. Prior 0.3.7 remained unchanged until verified replacement, then only its exclusive local lab resources were retired as authorized. Session improvement #81 and P2B are separate. No production/public claim. [Exact acceptance and limits](docs/LOCAL_CANDIDATE_0.3.8.md).

## [Locally and natively verified — unpublished experimental 0.3.7 P1 selectors]

- Integrated explicit TCP/UDP numeric source and destination port interval sets (#70): source optional, destination required, max15 units each (single=1, range=2); strict canonical typed rows, modal preview and lifecycle, management protection, version discovery, no Any multiport or source-only mutation. Mandatory native P0/P1 browser qualification, previous safe recovery and signed package gates retained. Prior locally accepted 0.3.6 stays unchanged during independent qualification. No public/production claim. [Scope and gates](docs/LOCAL_CANDIDATE_0.3.7.md).

## [Locally verified, unreleased — experimental local 0.3.6 P0 protocols]

- Integrated version-gated explicit native protocol model #61/#65/#68: TCP/UDP single/range, Any single destination port (TCP+UDP only), selected portless protocol/family compatibility, exact preview and read-only broad/unknown rules. Reject unsafe Any range/list before compiler, preserve modal and dual state recovery. Mandatory actual native UI P0 gate and original resource/security/host acceptance. P1/P2 separate; no full UFW CLI or public/production claim. Actual isolated Windows P0 full launcher and real Chromium packet/kernel/modal/rollback and prior feature tests passed; original native actual backend passed, test-only CDP installed-browser rerun pending. No runtime redeploy solely test-only; no production/publication.

## [Locally verified, unreleased — experimental 0.3.5 rule lifecycle]

- Integrated explicit individual durable rule disable/enable/discard (#48): review active/disabled/absent transition, exact verified desired logical ordering, snapshot-bound identity and dual-preimage independent recovery. Explicit protected/drift/overlap/unsupported states and blocked global switch, preserve all original role/CSRF/recovery gates. Clear exclusive editor state near row controls and conspicuous contextual destructive deletion review (owner #46 feedback); existing exact 90-second independent confirmation remains. Owner #63 consistent immediately visible accessible action dialogs for Firewall and Services/package forms and exact confirmation, persistent pending/job state on close/re-entry. Separate fresh exact Windows and native Ubuntu qualify locally; old diagnostic artifact retained as separate evidence, Activity read-only contention fixed with bounded retry (#67). No public release or production qualification.

## [Locally accepted, unreleased — experimental 0.3.4 integrated usability]

- Integrated user-requested structured firewall rule UX and typed backend, selected-service journal modal, session lifecycle and scoped host Overview (see individual issue evidence). Version metadata synchronized to 0.3.4. Individual rule durable toggle remains separate unless qualified; preserve exact Safe Apply and protected operations. Actual fresh Windows lab qualified locally: 104 typed CRUD transactions and exact preimage/kernel restoration, visible pending controls and verified timeout reconciliation, actual journal and container OS/resources, fixed session/cross-tab, signed packages. Prior 0.3.3 lab retired only after verified replacement; no unrelated project or public release changes. Independent production qualification remains incomplete. [Exact evidence](docs/LOCAL_CANDIDATE_0.3.4.md).

## [Development — selected journal UX, unpublished]

### Fixed
- [#45](https://github.com/mehrdadbahrainy/wallforge/issues/45): selected Logs opens an immediately visible accessible native modal with correct service title, bounded 50 entries, human-readable local time and timezone, local text filter, explicit loading/empty/error/retry, wrap, keyboard focus/Escape/close and cancelled stale reads. Existing role/mode and selected-unit authorization remain unchanged; current local 0.3.3 artifact not modified.

## [Locally accepted, unreleased — experimental 0.3.3 stabilization]

### Fixed
- [#41](https://github.com/mehrdadbahrainy/wallforge/issues/41) scoped UI development: serialize service inventory/journal and package job/update GETs in Services, at most two deferred retries only for exact broker-busy 409, cancel queued/in-flight reads and timers on navigation, preserve selection on retry; do not replay POST preview/confirmation/service mutations. Exact actual fresh installed Windows five genuine 409/409/200 automatic GET recovery scenarios passed, no manual Refresh or mutation replay. Prior 0.3.2 remains unchanged.

- Candidate-only response allocation reduction in the fixed agent broker, based on native sampled allocation profiling (#17): bounded cleared pooled buffer, independently owned JSON response, unchanged request/response/time/concurrency/authorization/recovery limits. Exact current candidate full native and 3/3 strict independent 30-pair +180 soak pass; prior baseline diagnostic 0/3 strict red, two hosted cgroup prerequisites remain red. #17 remains open; no GC policy change. [Evidence and tests](docs/AGENT_RESPONSE_ALLOCATION.md).

## [Historical accepted local 0.3.2 candidate — unpublished]

### Fixed
- Candidate-only SSH socket activation regression [#40](https://github.com/mehrdadbahrainy/wallforge/issues/40): if OpenSSH is installed but its daemon has not started, securely establish its fixed root-owned runtime directory under `/run` before validating the real `sshd -T` configuration. Preserve effective listener and management-port protection, fail closed for malformed configuration, untrusted ownership/mode or symlinks. No service start, privileges or firewall bypass; real socket-only stop/restart acceptance required.

### Added
- Installed package updates with current/candidate, eligibility, blocked reasons, bounded search/page, single/selected/all-eligible preview; catalogue package installation preview ([#31](https://github.com/mehrdadbahrainy/wallforge/issues/31), [#32](https://github.com/mehrdadbahrainy/wallforge/issues/32)).
- Shared exact package change/dependency/origin/size plan, explicit confirmation, expiry/conflict and actor-bound server job status; no unconditional package mutation, safe-cancel or rollback guarantee. Integrated bounded signed-source API/worker with actor-bound expiring plans, exact dependency revalidation under locks, package result verification, and explicit failure/interruption state; real exact installer/qualification gates remain separate. Version metadata synchronized to 0.3.2, no public release. See [help](docs/PACKAGE_TRANSACTIONS_CANDIDATE.md) and [epic #34](https://github.com/mehrdadbahrainy/wallforge/issues/34).

### Security / limitations
- Generalized transaction policy denies unsafe/protected, held, pinned, removal or untrusted changes and serializes with the host operations. Preserve a separately named, explicitly consented selected initial install for absent UFW/OpenSSH with signed new-only dependency restrictions, not a bypass for upgrades. No universal APT rollback.

## [Historical local 0.3.1 candidate — owner accepted, unpublished]

### Added
- Experimental opt-in host-attested writable isolated Docker lab ([#21](https://github.com/mehrdadbahrainy/wallforge/issues/21)), separate from default read-only Docker; same allowlist, role/CSRF/recovery protections and no host configuration changes. Qualification incomplete.
- Candidate-only separate admin APT catalogue ([#19](https://github.com/mehrdadbahrainy/wallforge/issues/19)): bounded literal package-name search/page, local description and installed/candidate state, observed index mtimes, evidenced installed-package unit files (candidate relationship unknown without verified Contents), explicit changed/unavailable/empty states, no network/privilege/new installation permission. Existing native operations and Docker read-only mode preserved. [Help](docs/APT_CATALOGUE.md).
- Installed service units: combined case-insensitive name, runtime, exact load/boot policy filters; deterministic accessible column sorting, result count and reset without changing service authorization or inventing inactive state ([#20](https://github.com/mehrdadbahrainy/wallforge/issues/20)). See [guide](docs/SERVICE_INVENTORY_FILTERS.md).

### Changed
- Candidate version metadata 0.3.1 synchronized across API, frontend, health channel, UI, archive and VERSION.txt. No tag/publication.
- Candidate-only visual-system overlay: semantic design tokens, shared dark forms and table patterns, compact shell, outer-right main scroll, sticky service search/header, and explicit loading/unavailable/empty/read-only states. See [UI design system](docs/UI_DESIGN_SYSTEM.md) and [#16](https://github.com/mehrdadbahrainy/wallforge/issues/16). No authentication or backend permission changes.

### Fixed
- Candidate-only selected APT metadata race during package installation: single cache-write-disabled policy lookup with one bounded retry of the observed exit-100 synchronization race, explicit unknown/retryable/unavailable metadata without losing service/job status or enabling installation. ([#25](https://github.com/mehrdadbahrainy/wallforge/issues/25))
- Keep the desktop header and side navigation stationary while the main pane scrolls; retain keyboard and mobile access, and sticky headings in wide local account/group tables. Browser regression covers both roles. ([#12](https://github.com/mehrdadbahrainy/wallforge/issues/12))
- Show real local service/package inventory in the isolated Docker lab, distinguish unavailable, empty and filtered states, and clearly identify the read-only mode. Host service/package mutations, journals and Safe Apply remain unavailable in the default read-only lab; only the separate attested experimental writable lab can request existing allowlisted operations. Native installer and mutation safeguards remain unchanged. ([#10](https://github.com/mehrdadbahrainy/wallforge/issues/10))


## [0.3.0] — Ubuntu service administration

### Added
- Admin-only systemd installed unit inventory (runtime, load, boot state), selected APT catalogue, bounded journal viewing, and allowlisted lifecycle actions.
- Dedicated fixed package installation unit, explicit acknowledgment and durable audit.
- UFW engine enable/disable through preview, independent rollback and explicit confirmation.
- Native VM service, package and journal tests; authorization, invalid input and service-resource regression checks.

### Security / limitations
- No arbitrary service/package names, shell, removals or package upgrades. SSH stop/restart/disable and WallForge control plane protected. Logs are bounded but can contain sensitive data. Package installs can trigger service startup/dependencies; not automatically reversible. Independent audit remains outstanding.


All notable changes to WallForge will be documented here.

This project follows [Semantic Versioning](https://semver.org/) and a versioned [roadmap](docs/ROADMAP.md). Use the categories **Added**, **Changed**, **Fixed**, **Security**, **Breaking**, and **Known issues** where relevant.

## [0.2.0] — Safe Apply

Release status, date, exact source and completed CI evidence are authoritative on the [v0.2.0 GitHub release](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.2.0) (unavailable until the publication gate passes).

### Added
- Admin-only Safe Apply for explicit IPv4/IPv6 inbound TCP/UDP UFW rule create/replace/delete, preview, confirm and timed host-side rollback.
- Root-owned Unix socket broker, durable snapshot, independent systemd recovery timer and pre-UFW boot recovery.
- Bounded persistent root-only firewall audit history, admin-only Activity view and audit storage failure protection.
- Production Angular Chromium lifecycle/GC memory regression, native process-memory and latency tests, and exact package acceptance/release gates.

### Security
- Reject protected management ports, unsupported rule changes, overlapping rules, stale previews and unauthorized operations; preserve previous tags and packages.
- Native installation or upgrade requires recoverable host, active UFW for mutations and verified checksums. No independent security audit.

See [scope and verification](docs/V0.2.0_VALIDATION.md). Actual release provenance and gate results are attached on the release page after CI passes.

## [0.1.0] - 2026-12-05 UTC

Published [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0), native Ubuntu 24.04 x64 stable read-only foundation, source `8bb2bcb967862976676439cd8edf02fa158d9dcd`. The binary archive is the exact validated candidate, SHA256 `a7700c212fd3476c2a6fc29660463e23d6989c2d8526591d453659f798a79be6`.

### Added
- Native Ubuntu bundle and systemd installation, HTTPS loopback health, local PAM authentication, Linux-group roles, UFW and user/group inventory, admin-only recent audit.
- Native VM install/reinstall/reboot and live role revocation checks; isolated IPv4/IPv6 enforcement and browser/coverage workflows.

### Security
- Restricted root helper and UFW reader; no host mutation operations, no default interactive account, no direct Internet exposure. Independent security review remains outstanding.

### Known issues
- In-memory audit resets on restart; journal persistence is host dependent. Fixed initial certificate is not automatically renewed. Only documented Ubuntu 24.04 x86_64 systemd support is verified; no universal compatibility.

See [release evidence](docs/CI_STATUS_v0.1.0.md). Older entries below are historical.

## [0.1.0-rc.2] - 2026-12-04

Published [v0.1.0-rc.2](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0-rc.2) by GitHub Actions on main commit `6b46926046d9c98bcd58143a34ce3597a2b98500`. [Run 93](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47364967856): six successful jobs (API, Angular, Linux integration, package build, exact artifact validation, publication). Archive 48,901,399 bytes; SHA256 `593312bfd6e833501595eff0fec9494e753f50c99ec745df626a7b6a5a00364b`. The earlier HTTP 429 test collision was resolved by isolating the login-budget suite in a fresh service process; security limits retained. Independent security review, full measured coverage, external IPv6 traffic and real systemd/reboot/journal persistence remain unverified. Historical RC1 evidence below is not RC2 evidence.

### Added
- Published read-only PAM/UFW/user inventory and SVG UI preview, with checksummed Linux x64 package.
### Fixed
- Isolated consecutive login test suites without weakening rate limiting.
### Known issues
- Docker preview only; not production-ready.

> Historical development notes follow.

## [Unreleased]

### Post-RC1 UI update
- Added transparent path-only SVG derivatives of the approved logo, including a light variant for dark surfaces.
- Removed white logo backing and the slogan beneath the logo; redesigned responsive header identity, read-only status and user controls.
- Existing RC1 archive remains unchanged; this UI follow-up requires a later package build.

### v0.1.0-rc.1 preparation
- Integrated the original approved wordmark/favicon and app icons without redesign.
- Built and installed a checksummed self-contained Linux x64 Docker preview package;87 automated/package checks and13 Chrome UI scenarios passed.
- Preserve existing administrator credentials on reinstall; make E2E runners wait for verified HTTPS and fail on failed result rows.
- Pre-release only; independent security review and real VM/systemd/reboot acceptance remain open. No release published.


### Added
- Angular 22 initial read-only management UI with login, firewall, accounts, and audit views (development branch).
- ASP.NET Core .NET 10 API with PAM authentication, Linux group-based roles, CSRF-protected sessions, login rate limiting, and read-only UFW/users endpoints.
- Fixed-command restricted sudoers policy, PAM service configuration, systemd development unit, and documented security boundaries.
- CI builds Angular and API; runs parsing/authorization smoke tests, Ubuntu PAM/UFW integration and authenticated HTTPS API session tests.
- English and Persian developer installation guides.
- Initial project vision, security principles, and preliminary architecture.
- Version-by-version roadmap through v1.2.0 with acceptance criteria and a Definition of Done.
- Standardized release note requirements.

### Changed
- None.

### Fixed
- Unknown API GET paths return JSON 404 instead of Angular HTML with 200.
- Failed sign-out retains the session and displays an error; expiration clears host data and permits a fresh login.
- Mobile navigation keeps descriptive accessible labels when visible text is hidden.
- Username validation matches the PAM helper's 32-byte boundary and rejects trailing newlines.
- Correct shell continuation in both Ubuntu installation guides.

### Security
- Bound privileged UFW reads with an argument-exact root-owned timeout; hang/cancellation/argument-denial regressions added. Update API and sudoers together.
- Ensure rejected UTF8 password buffers reach cleanup; explicitly disable service/preview core dumps and use private umask and journal routing. Live systemd/durable-journal validation remains blocked on an approved VM.
- All API responses use `Cache-Control: no-store`; added cookie expiration, CSRF and frontend session regression tests.
- Reworked PAM authentication to use a narrowly scoped, root-owned native verifier (after direct non-root PAM authentication failed on Ubuntu CI). Implemented role revocation checks, HTTPS-only session cookies and antiforgery protection in source. **PAM/UFW and HTTPS session behavior passed on a GitHub-hosted Ubuntu 24.04 runner.** Independent security review and real-VM/manual installation/upgrade verification are still pending; scoped Chrome/Edge E2E results are documented. Safe Apply/host-side rollback remains planned for v0.2.0.

### Breaking
- None.

### Known issues
- Approved Forge Shield Emblem asset is unavailable; logo and favicon replacement block release.
- Local Chrome UI and Docker Ubuntu validation are documented in `docs/TEST_REPORT_v0.1.0.md`. Real Ubuntu VM installation, active IPv4/IPv6 UFW, systemd/journald and additional browser coverage remain pending. No tagged release exists.
- No production security audit or system-level recovery test has been performed.

---

## Notes for maintainers

On each actual release:

1. Create a heading `## [X.Y.Z] - YYYY-MM-DD` and move only **implemented** items out of Unreleased.
2. Include **Added / Changed / Fixed / Security / Breaking / Known issues** sections, omitting empty sections as appropriate.
3. Add migration and operational recovery instructions when needed.
4. Link relevant PRs/issues and the release tag.
5. Do not mark a milestone complete unless its defined acceptance tests pass.

### Unpublished candidate — issue #21
- Opt-in fresh isolated Docker lab implementation with the same Safe Apply and selected service controls; actual Docker acceptance remains required.
