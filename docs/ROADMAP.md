# WallForge — Product roadmap

**Status:** [v0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0) released 2026-12-05 UTC as a read-only native Ubuntu foundation; v0.2.0 released 2026-12-27; exact-main validation is tracked in [PR #8](https://github.com/mehrdadbahrainy/wallforge/pull/8); v0.3.0 service-management implementation and validation tracked in [PR #9](https://github.com/mehrdadbahrainy/wallforge/pull/9); publication status is authoritative in [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest). Later milestones remain planned. See [release checklist](RELEASE_CHECKLIST_v0.1.0.md) and [remaining risks](SECURITY.md).

Our guiding rule is **security before feature count**. Each version has an explicit scope, exclusions, and exit criteria. Target versions may be adjusted before their implementation, but changes must be reflected here and in release notes.


> **Current plan (2026-12-31):** [v0.4.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0) is the latest published release: read-only Storage and installer experience, qualified for native Ubuntu 22.04 and 24.04 LTS x86_64/systemd. Two hosted Docker systemd jobs failed before application startup on the cgroup remount limitation, not passed. v0.5.0 operational diagnostics is the next planned milestone. The authoritative forward sequence is [Post-v0.3.15 product roadmap — fresh Ubuntu and operations](PRODUCT_ROADMAP_AFTER_0.3.15.md); historical releases/gates and earlier numbering are preserved. Future features remain planned until implemented and independently qualified.

## Version matrix

| Release | Theme | Changes / deliverables | Exit criteria |
| --- | --- | --- | --- |
| **v0.1.0 (released)** | Foundation / read-only | Angular + ASP.NET Core structure, local privileged agent boundary, Linux PAM login, `wallforge-admin`/`wallforge-viewer` authorization, UFW status & current rule inventory, local user/group inventory, read-only dashboard, audit trail groundwork, English/Persian docs, unit tests + GitHub Actions | Nonprivileged services, default-deny access, no arbitrary command endpoint, locked/expired accounts rejected, repeatable CI and manual installation |
| **v0.2.0 (released)** | Firewall management with recovery | Create/update/remove UFW rules, IPv4/IPv6 representation, input & conflict checks, plan/diff before apply, timed host-side rollback, explicit confirmation, concurrency lock, pre-change snapshot and audit records | Tested on disposable Ubuntu VMs: valid apply, unsafe apply rejection, timeout, browser disconnect, agent/API crash, restore after reboot where feasible; SSH lockout drill with out-of-band recovery |
| **v0.3.0** | Ubuntu service administration | Inventory of installed systemd services, runtime/boot state, bounded logs, selected package installation and allowlisted lifecycle controls, safe UFW state transitions | Isolated native Ubuntu tests, protected SSH/control plane, no arbitrary commands, audited and bounded package/service operations |
| **v0.3.15 (released)** | Dual Ubuntu native compatibility | Qualified native Jammy/Noble x86_64; UFW version-specific scope | Exact signed package, independent native gates; [official release](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.15) |
| **[v0.4.0 (released)](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0)** | Storage and installer experience | Read-only attached/mounted storage, accessible capacity/used/free charts; root summary, installer phase progress and package identity | Dual-native installed gates passed; known Docker pre-app limitation disclosed, no disk mutations |
| **v0.5.0 (planned)** | Operational diagnostics | Overview alerts/checklist, safe service logs and detail, local APT freshness, account/group read-only search and details | Bounded data, safe allowlists, accurate stale/unavailable states, no new unrestricted writes |
| **v0.6.0 (planned)** | Linux users and groups | Protected human account lifecycle, local group/role separation | Fresh authorization, no self/last-admin lockout, credential safety and audit |
| **v0.7.0 (planned)** | SSH & sudo | Reviewed key and privilege changes; independent recovery | Syntax checks, actual alternate access and lockout regression |
| **v0.8.0 (planned)** | Fresh-server readiness, firewall and exposure | Guided inspect/plan/confirm workflow, safe inactive-UFW bootstrap, listener/Docker visibility | Independent packet/recovery tests, no blind enable or auto-hardening |
| **v0.9.0 (planned)** | Activity, maintainability | Persistent cross-module audit/search/export, backup/restore/uninstall/upgrade, TLS health, EN/FA accessibility | Durable redacted audit, recovery drills and native compatibility |
| **v1.0.0 (planned)** | Single-host stable | Independent security review and representative acceptance, long soak, tested recovery | All gates pass; no unresolved high-risk path |
| **After v1.0** | Optional future scope | nftables and multi-server management | Separate owner decision and qualification |

## Detailed milestones

### v0.1.0 — foundation and visibility
**Added**
- Angular single-page app with responsive dark/light UI: login, Overview, Firewall (read-only), Users (read-only), Activity.
- ASP.NET Core API running under an unprivileged Linux service account.
- PAM authentication using a tightly scoped privileged authentication helper, without storing Linux passwords in the WallForge database.
- Authorization: `wallforge-admin` (read/write when supported), `wallforge-viewer` (read-only); explicitly assigned OS group membership is mandatory. PAM success alone does not authorize access.
- Protected session cookies (HttpOnly, Secure, SameSite), CSRF defenses, brute-force protection, safe logout/session expiration, and fresh group/account-state verification for privileged requests.
- Fixed-command sudoers boundary for local PAM authentication and UFW inspection; dedicated mutation agent deferred to v0.2.0.
- UFW status/rule list and POSIX account/group inventory (no changes permitted in this release).
- Basic audit events: authentication result, denied actions, and agent calls.
- Unit/integration checks, CI, architecture and security documentation.

**Not included:** editing UFW, editing accounts, SSH keys, sudo, remote server management.

**DoD:** demonstrate login as admin and viewer, denial as ordinary Linux account, locked/expired account rejection, and API refusal of all mutation endpoints.

### v0.2.0 — firewall changes and Safe Apply
**Added**
- Validated UFW rule creation, change, and deletion; IPv4/IPv6, protocol, ports and CIDRs.
- Changeset preview and explicit validation, including probable SSH access impact.
- Host-side snapshot + independent scheduled rollback (survives browser disconnect and API process restart); explicit acknowledgement to cancel rollback.
- One in-flight pending change per host, with tamper-resistant change ID and complete audit record.
- CI regression baseline for production Chromium lifecycle/GC memory, native process resource/latency and managed .NET forced-GC retention; exact package upgrade/reinstall and reboot recovery. [Acceptance/security matrix](V0.2.0_VALIDATION.md).

**DoD:** run on disposable VMs and prove rollback works after lost browser, timeout, and API/agent failure; document residual risks, including reboot/scheduler behavior and any UFW/Docker interactions.

### v0.3.0 — Ubuntu service administration (priority)
- Display installed systemd service units and active/load/boot states; view selected service package installation/candidate state from dpkg/APT.
- Administrator-only bounded journal viewing, explicit selected-package installation and allowlisted lifecycle operations. Distinguish runtime state from automatic boot enablement.
- Protect SSH and WallForge management services from disruptive operations, require explicit confirmation and audit; no general shell or arbitrary package strings.
- UFW activation/deactivation requires recoverable safeguards; refuse changes if the management path cannot be protected.
- **DoD:** native Ubuntu VM acceptance, authorization, adversarial input, audit, package/service state verification, lifecycle and resource/memory regression checks.

### Local v0.3.1 candidate (unreleased, separate from published 0.3.0)
- Candidate scope: approved visual system [#16](https://github.com/mehrdadbahrainy/wallforge/issues/16), better installed-service filtering/sorting [#20](https://github.com/mehrdadbahrainy/wallforge/issues/20), separate read-only dynamic local APT catalogue [#19](https://github.com/mehrdadbahrainy/wallforge/issues/19), selected APT metadata race handling [#25](https://github.com/mehrdadbahrainy/wallforge/issues/25), and experimental host-attested isolated writable lab [#21](https://github.com/mehrdadbahrainy/wallforge/issues/21).
- Honor existing native selected-package install allowlist and Docker read-only security unless a separately isolated lab capability is qualified. Independent audit #7, representative pre-production #11 and memory stability #17 remain open.
- Version/packaging uses 0.3.1 local candidate; qualification separate and incomplete; no public 0.3.1 release is asserted. Preserve v0.4.0 user management and later milestone sequence. See [catalogue candidate help](APT_CATALOGUE.md).

### Local v0.3.2 integrated candidate — verified package transactions (unpublished)

- P0: installed updates/eligibility and single/selected/all-eligible previews ([#32](https://github.com/mehrdadbahrainy/wallforge/issues/32)); catalogue installation via exact signed-source plan, explicit confirmation, revalidation, job/status/audit ([#31](https://github.com/mehrdadbahrainy/wallforge/issues/31)). No arbitrary command/source, uncontrolled upgrade, unsafe removal, or implicit rollback.
- Broader package/service maintenance requirements and staged P0/P1/P2 acceptance are recorded in [Epic #34](https://github.com/mehrdadbahrainy/wallforge/issues/34). Do not delay the current narrowly scoped candidate by declaring the entire epic complete.
- Integrated UI/backend source and metadata 0.3.2; exact local/native/writable lab acceptance and production qualification remain distinct gates. Accepted local 0.3.1 remains unchanged. [User guide](PACKAGE_TRANSACTIONS_CANDIDATE.md).

### Local v0.3.3 experimental stabilization (unpublished)
- Scope #41 actual transient read coordination in Services and #17 measured #37 allocation-path candidate based on #39 same-VM paired evidence. Preserve current package/service capabilities, role and safety limits, no mutation replay.
- Exact #43 0.3.3 passed installed Windows and current native/comparative qualification locally; maintain as historical baseline. The next 0.3.4 passed separately authorized fresh local acceptance; [qualification checklist](LOCAL_CANDIDATE_0.3.3.md). No new module features or public release, no change to 0.4.0 roadmap.

### Local v0.3.4 integrated usability candidate (locally accepted, unpublished)
- [#45](https://github.com/mehrdadbahrainy/wallforge/issues/45) visible selected-service journal, readable local time, bounded safe read and accessibility.
- [#46](https://github.com/mehrdadbahrainy/wallforge/issues/46) authoritative structured firewall rule UX and compact safe pending review, coordinated server contracts #47/#48, separate qualification. Owner 50-rule workflow feedback; do not guess rule identity/family or fake a toggle.

- Session identity/expiry and authenticated Overview host OS/resources, preserve explicit boundaries. Independently validate all new functionality and existing rollback/package/role/resource gates. Actual local 0.3.4 accepted; previous local-only 0.3.3 removed after verification/owner direction; independent operational gates remain open. No public release.

### Local v0.3.5 individual rule lifecycle (locally verified, unpublished)
- #48 native-qualified backend with explicit per-rule disable, re-enable, discard desired state and exact dual rollback/boot recovery; integrated UI and actual isolated Windows/native/resource gates passed locally; owner-approved 0.3.4 test rules unchanged during verification. Full [UFW capability inventory #60](https://github.com/mehrdadbahrainy/wallforge/issues/60) and further protocol/parameter scope separate; no claim complete UFW coverage.
- #63 owner action dialogs: coherent accessible modal for every existing Firewall and Service/package action form, preview and explicit review/confirm; persistent authoritative pending banner/job status on close/navigation. Read-only modules stay read-only; future CRUD follows the documented visual governance.
- #46 exclusive editor affordance: clarify why other rows are disabled while Add/Edit is open; offer jump/cancel, preserve one draft and protected-rule guard. Make destructive deletion review and confirmation explicitly distinguishable from ordinary edit, retaining independent Safe Apply timer and rollback.

### Local v0.3.6 UFW P0 protocols (locally verified, unpublished)
- #60 capability matrix / #61 P0 exact qualified UFW version: TCP/UDP explicit single/range, Any single port represents TCP+UDP, selected native portless protocol/family, exact typed server capability contract. #65 backend actual native tested qualified package version; #68 UI exact integration, mandatory live P0 native browser and actual isolated Windows. No Any range/list, broad selectors protected, no invented support. P1 explicit source/destination selector sets and subsequent P2 staged separately. Owner-approved local 0.3.5 remained unchanged during fresh actual 0.3.6 acceptance and retired only after authorized verified replacement.

### Historical planned v0.4.0 — Linux account administration (superseded numbering)
**Added**
- Create/lock/unlock non-system accounts, manage supplementary groups, inspect shells/home directories and UID/GID.
- Carefully designed account removal with two-step confirmation, optional home retention, and explicit audit.
- Protected-account rules: no modifications to root/system users, last administrator, or currently executing privileged identity.
- Fresh authorization on each management operation to handle mid-session role/account changes.

**DoD:** a suite of isolated host tests verifies the protected-user and last-admin safeguards.

### Historical planned v0.5.0 — SSH and sudo management (superseded numbering)
**Added**
- Per-account `authorized_keys` inventory/add/revoke, preserving file permissions and ownership.
- Review-based sudo group/policy changes; syntax validation with `visudo` for supported policy files.
- Recovery-first checks to preserve an alternative trusted administrator access path.

**DoD:** fail closed on invalid SSH/sudo changes, demonstrate recovery from a rejected modification, and log actor/target/before-and-after policy.

### Historical planned v0.6.0 — exposure and audits (superseded numbering)
**Added**
- Docker published port visibility and warnings where Docker networking bypasses expected UFW rules.
- Listener inventory, search/filter and export for audit events, actionable configuration warnings.

**DoD:** container networking behavior is tested and UI explicitly labels findings as observations, not a security guarantee.

### Historical planned v0.7.0 — installation and maintainability (superseded numbering)
**Added**
- Documented Ubuntu LTS installation/upgrade/remove flow, systemd hardening, lifecycle health endpoints, backups.
- Internationalized interface strings (EN/FA), contributor and release documentation.

**DoD:** clean-machine install, upgrade and rollback instructions validated on supported Ubuntu versions.

### v1.0.0 — single-host stable
**Added/changed**
- Close security gaps found during threat modeling; complete test coverage and documented recovery drill.
- Accessibility and reliability improvements. Freeze and document the supported API surface.

**DoD:** pass security checklist, e2e system tests, installation & restore drills, and publish complete signed/reproducible artifacts when feasible.

### Future after v1.0
- **v1.1.0**: optional nftables backend (not a promise to manage firewalld concurrently).
- **v1.2.0**: securely enrolled multi-server management, still without an arbitrary remote terminal.

## Explicit non-goals for v1.0
- Public-facing internet management panel by default.
- Arbitrary root shell, user-written scripts, or unrestricted command execution.
- Password storage or a separate database of Linux login passwords.
- Editing Docker's iptables/nftables rules directly.
- Cloud management, SSH proxying, or multi-host management.
- Guaranteeing prevention of all SSH lockouts; out-of-band recovery remains required for initial deployment.

## Definition of Done for **every** version

A version is not complete merely because its UI exists.

1. Scope and acceptance criteria checked off with evidence.
2. Unit and integration tests pass; host-affecting features pass isolated-VM end-to-end tests.
3. Security regression checks, least-privilege review, no known high-risk exploit path.
4. Installation/upgrade notes and documentation updated in **English and Persian**.
5. `CHANGELOG.md` finalized under a release heading with **Added / Changed / Fixed / Security / Breaking / Known issues** as applicable.
6. GitHub Actions green on the release commit, tagged `vX.Y.Z`, artifacts generated, GitHub Release with clear known limitations.

## Semantic Versioning / release changes

- **Patch** `0.x.y` or `1.x.y`: bug fixes, security patches, documentation fixes; **no new headline features**.
- **Minor** `0.x.0` before 1.0: a planned feature milestone, potentially with breaking adjustments explicitly documented.
- **Minor** `1.x.0` after 1.0: backwards-compatible features; incompatible API changes require a new major version.
- Every change must link to an issue/PR and a roadmap release target. A feature moves only after its stated security prerequisites are complete.
- If scope changes, update this roadmap **before release**, not retroactively. Mark completed work only after a tagged release exists.

---

## خلاصه نقشه راه فارسی

**به‌روزرسانی ۳۱ دسامبر ۲۰۲۶:** نسخه [۰.۴.۰](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0) با Storage فقط‌خواندنی و بهبود مراحل نصب منتشر شد. آزمون‌های بومی هر دو Ubuntu 22.04 و 24.04 LTS موفق بودند؛ دو آزمون Docker systemd در محدودیت cgroup میزبان پیش از اجرای برنامه ناموفق ماندند. نسخه ۰.۵.۰ مرحله برنامه‌ریزی‌شده بعدی است. مسیر جدید و جزئیات هر نسخه در [رودمپ پس از 0.3.15](PRODUCT_ROADMAP_AFTER_0.3.15.md) ثبت شده؛ شماره‌گذاری آیندهٔ جدول تاریخی زیر جایگزین شده است.

نسخه 0.1.0 به صورت فقط‌خواندنی برای نصب بومی اوبونتو منتشر شده است. نسخه 0.2.0 منتشر شده و نسخه 0.3.0 اولویت توسعه مدیریت سرویس‌ها است.

| نسخه | امکانات و تغییرات |
| --- | --- |
| **0.1.0 (منتشر شده)** | ساختار Angular و ASP.NET Core، ورود با PAM، نقش‌های گروهی لینوکس، نمایش فقط‌خواندنی UFW و کاربران و گروه‌ها، ثبت رخدادها، تست و CI |
| **0.2.0** | افزودن، ویرایش و حذف قانون UFW، بررسی اثر تغییر روی SSH، پیش‌نمایش تغییرات، بازگشت خودکار در صورت تایید نشدن، پشتیبانی IPv4/IPv6 |
| **0.3.0** | نمایش سرویس‌های نصب شده و بسته‌های قابل نصب منتخب، وضعیت اجرا و راه‌اندازی خودکار، مشاهده محدود لاگ، نصب و کنترل ایمن، حفاظت دسترسی SSH و فایروال |
| **0.4.0** | ایجاد و غیرفعال‌سازی کاربران محلی، مدیریت عضویت گروه‌ها، حذف کنترل‌شده با محافظت از مدیر اصلی و کاربران سیستمی |
| **0.5.0** | مدیریت کلیدهای SSH، دسترسی‌های sudo با اعتبارسنجی و حفاظت در برابر قطع مسیر مدیریت سرور |
| **0.6.0** | مشاهده پورت‌های منتشرشده Docker و سطح دسترسی واقعی شبکه، هشدارهای امنیتی و گزارش‌های ممیزی |
| **0.7.0** | نصب و ارتقا روی اوبونتو، سرویس‌های systemd، پشتیبان‌گیری و بازیابی، تکمیل ترجمه و مستندات |
| **1.0.0** | انتشار پایدار تک‌سروره پس از آزمون‌های امنیتی، بازیابی و پایداری |
| **1.1.0** | پشتیبانی اختیاری از nftables |
| **1.2.0** | مدیریت چند سرور با ارتباط رمزگذاری‌شده و احراز هویت‌شده |

**قانون انتشار:** هر نسخه باید فهرست دقیق قابلیت‌های جدید، تغییرات، اصلاح خطاها، موارد امنیتی و محدودیت‌های شناخته‌شده داشته باشد. تا زمانی که تست‌ها و معیارهای پذیرش کامل نشده‌اند، آن نسخه منتشرشده محسوب نمی‌شود.

- [#21](https://github.com/mehrdadbahrainy/wallforge/issues/21): capability parity across supported environments with separate Docker, VM and bare-metal evidence; fresh isolated Docker candidate, not released. [Acceptance contract](DOCKER_LAB_WRITABLE.md).

### Local v0.3.7 P1 explicit numeric selectors (unpublished; combined locally and natively verified)
- Pair #71 native-qualified backend and #74 Chromium-tested UI; exact source/destination single/list/range selectors for explicit TCP/UDP only (max15 units each), no source-only or Any multiport. Preserve typed Safe Apply and recovery; mandatory P0/P1 native browser, exact isolated local Windows and prior regression gates. P2 remains separate.

### Local v0.3.8 P2A typed host direction/existing interface (unpublished; combined locally and natively verified)
- Pair exact #77 reviewed native-tested backend and #82 Chromium-tested UI; incoming/outgoing host scope, actual existing interface ifindex bound, explicit outgoing TCP/UDP both selectors protect local source and remote destination; preserve old inbound and all exact dual recovery. P2B route/FORWARD separate; no topology/default policy changes. Mandatory P0/P1/P2A native browser and fresh actual isolated Windows packet/recovery passed; exact 21/24 CI with only disclosed hosted cgroup prerequisites and historical baseline comparator red, candidate strict 3/3. [Exact evidence and limits](LOCAL_CANDIDATE_0.3.8.md). P2B route/FORWARD, ICMP/SCTP #80, and session-idle improvement #81 remain separate and not included. Independent #7/#11/#17 remain open.

### Provisional combined A1 0.3.12 scope (#94)

Exact reviewed A1 backend #95 and UI #98 are provisionally combined after P2C. Native installed read-only catalogue only: trusted bounded definitions and explicit numeric expansion, unavailable/opaque/protected/duplicate/source flags and admin role. Mandatory actual installed browser and native backend no-write qualification, all previous gates preserved. A2 profile rule mutation and other later phases remain separate. Combined native, strict resource and Windows acceptance pending.

### Provisional combined P2C 0.3.11 scope (#89)

Reviewed backend #90 and typed UI #93 are provisionally combined only after the prior P2A/session and P2B candidate sequence, with the latest exact session resource correction. Native bounded host TCP/UDP per-rule logging and comment metadata only. Mandatory real installed browser combined with exact native backend packet/counter/rollback gate; prior route browser+peer, unshortened 20-minute session scenario, strict resource and other native gates unchanged. Combined qualification and fresh Windows acceptance pending; no production/publication. No P3 routing/sysctl/NAT or LIMIT work.

### Provisional combined P2B 0.3.10 scope (#78)

- Separate cloud-only integrated candidate pairs reviewed #83 backend/#88 UI with #87 P2A/session source, preserving all security/resource gates. The 0.3.9 strict resource failure still requires an independently qualified successor before finalization. Mandatory installed route browser alongside exact disposable backend routed peer fixture and native packet/kernel/rollback/boot, prior P0/P1/P2A/session and Windows gates. No product global forwarding/routing/NAT changes, main merge, publication or installation. [Scope and gates](P2B_INTEGRATED_CANDIDATE.md).
