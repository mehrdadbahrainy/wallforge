# WallForge

**Safe. Simple. Open.**

WallForge is an early-stage, open-source web application for **safe Ubuntu firewall, service and local Linux access management**.


> **Latest public release: [v0.4.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0) (2026-12-31 UTC).** Read-only Storage inventory and capacity for root and supported mounted filesystems, attached/unmounted storage shown separately, Overview summary, installer stage progress and final verified package identity. The next planned milestone is v0.5.0; see the [product roadmap](docs/PRODUCT_ROADMAP_AFTER_0.3.15.md).
>
> Exact release source `ea507b3759ad1fd4d893611b9b33390392a0a7cc` passed the native Ubuntu 22.04 and 24.04 LTS x86_64 gates. Two Docker systemd jobs stopped before the application because the hosted cgroup could not be remounted writable; they were not passed. See the [native gates](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52868924601) and [verified publication](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52988975771). Install only official public release assets after checking `CI-GATES.json`; a source checkout or candidate artifact is not a release.

## Ubuntu version support

| WallForge release | Ubuntu 22.04 LTS (Jammy) | Ubuntu 24.04 LTS (Noble) |
| --- | --- | --- |
| [v0.3.14 (published)](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.14) | Not qualified | Qualified |
| [v0.3.15 (published)](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.15) | Qualified in exact native release gates | Qualified in exact native release gates |
| [v0.4.0 (published)](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0) | Qualified in exact native release gates | Qualified in exact native release gates |

Both targets require native Ubuntu x86_64 with systemd; Docker is a distinct limited lab, not an equivalent production target. v0.3.15 targets exact Ubuntu UFW `0.36.1-4ubuntu0.1` on Jammy (VRRP unavailable) and `0.36.2-6` on Noble. Unknown releases fail installer preflight; unknown UFW versions or drift fail closed for affected typed capabilities. For each version, the official release page and its `CI-GATES.json` must confirm both native validators passed for the same signed package; if the page is not public or the evidence is missing, that version is not qualified for installation. No independent security audit or production deployment guarantee.

Versioned v0.3.15 guides: [English](docs/INSTALL_v0.3.15.en.md) · [فارسی](docs/INSTALL_v0.3.15.fa.md) · [Release notes](docs/RELEASE_NOTES_v0.3.15.md). Use the official release assets and checksums when the release is public.

## Install a qualified public release

- [v0.4.0 release assets and installation instructions](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0): Ubuntu 22.04 and 24.04 LTS x86_64/systemd, with read-only Storage and clearer installer progress. Verify the signed package and `CI-GATES.json` from that release.

- [v0.3.14 download and installation guides](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.14): Ubuntu 24.04 LTS x86_64 only.
- [v0.3.15 download and installation guides](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.15): Ubuntu 22.04 and 24.04 LTS x86_64, **only when the official release is public and `CI-GATES.json` confirms dual native qualification**. Do not install an unpublished candidate or use v0.3.14 on Jammy.

> [!WARNING]
> Not independently security audited. Use a recoverable Ubuntu host and trusted access only. The API listens on loopback HTTPS; never expose it directly on the Internet.

## Historical UFW development records (pre-v0.3.14 acceptance; superseded by the published release)
A1 [installed application profiles catalogue](docs/UFW_A1_UI_CANDIDATE.md) (#94) is provisionally combined in experimental 0.3.12: bounded read-only trusted installed profile definitions, explicit numeric TCP/UDP expansion, source digests, UFW version and unavailable/protected/duplicate indicators. Exact local files NSS only; no profile selection for mutation, A2/update/add-new/default or firewall writes through the catalogue. Exact combined native/resource/Windows gates pending.

D1 [typed read-only UFW status details](docs/UFW_D1_UI_CANDIDATE.md) provisionally integrates in 0.3.13. Separate configured values and managed chain presence, unknown/mismatch, provenance, config-only during pending rollback, on-demand cooldown/stale snapshot and no effective policy inference. No raw-style report, arbitrary command, new kernel probe or settings mutation. Native exact qualification and earlier gates pending.

A2 [native singleton destination application rule](docs/UFW_A2_UI_CANDIDATE.md) provisionally integrates in 0.3.14: explicit single TCP/UDP destination port and host-IN networks, exact trusted definition/source/catalogue digests, independently qualified profile lifecycle with durable rollback. No app definition writes, no route/annotation combination on the same rule, and active profile mode cannot coexist with native annotations or routed rules. Inactive desired opposite-mode records remain saved read-only. No unsupported combinations or readiness claim.

P2C [per-rule native logging and comments](docs/P2C_UI_CANDIDATE.md) (#89) is provisionally combined in experimental 0.3.11: stock-qualified host TCP/UDP only, typed none/log/log-all, bounded NFC comment metadata, explicit selected/result and independent rollback. Log NEW-only and log-all matching traffic reaching this rule, vendor rate 3/minute burst 10. Routed annotations, LIMIT, global logging or routing/NAT changes are not supported. Exact combined native/resource/Windows gates pending.

P2B [typed routed/FORWARD selectors](docs/UFW_P2B_UI.md) (#78) is a provisional combined experimental 0.3.10 draft after the independent P2A/session phase. Two distinct existing forwarding-enabled interfaces, explicit non-overlapping networks, bounded TCP/UDP both sides excluding management, and qualified existing stock reload/live FORWARD policy are required. No application sysctl/route/default/bridge/NAT changes. Combined actual native/Windows/resource gates pending; not production-ready or published.


P2A [host input/output and exact existing interface selectors](docs/UFW_P2A_UI.md) (#75) paired in experimental 0.3.8. Explicit outbound TCP/UDP requires bounded source and destination port selectors excluding all protected ports on both sides; no route/FORWARD, forwarding/sysctl, topology or default-policy changes. Interface identity revalidated through confirmation. Combined actual native installed browser and isolated Windows packet/browser/rollback qualification passed; see the [exact acceptance evidence](docs/LOCAL_CANDIDATE_0.3.8.md).
P1 [typed source/destination numeric TCP/UDP selector sets](docs/UFW_CAPABILITIES.md) (#70) is paired in the 0.3.7 local candidate after P0. Historical P1 qualification is preserved; public releases are unchanged. Expanded selectors require the qualified UFW package, preserve management/SSH protection and Safe Apply recovery; combined P1 UI and actual installed Windows/native qualification passed, with hosted prerequisite and historical baseline red. No arbitrary rule strings, named services, interface/route or framework mutation.

## Architecture

- **Frontend:** Angular + TypeScript
- **API:** ASP.NET Core (unprivileged service)
- **Host read boundary (v0.1):** unprivileged API invokes two fixed, argument-exact root operations: a tiny native PAM verifier and read-only `sudo -n /usr/bin/timeout --signal=TERM --kill-after=1s 6s /usr/sbin/ufw status numbered`; v0.2 adds a separate root-owned constrained mutation agent and independent host recovery.
- **Firewall:** UFW initially; nftables backend planned after v1.0
- **Authentication:** Linux PAM, with independent authorization via `wallforge-admin` and `wallforge-viewer` OS groups
- **Deployment:** single Ubuntu host at first, trusted HTTPS management network only

Local Linux accounts authenticate to WallForge through PAM; there is **no second password database**. PAM login does not by itself confer WallForge access. Root login is disabled by default, access is denied unless explicitly authorized, and privileges must be checked again for sensitive requests.

## Implemented capabilities by version

| Version | Implemented scope |
| --- | --- |
| 0.1.0 | Read-only UFW, local users/groups, PAM auth, roles, audit |
| 0.2.0 | Safe UFW rule CRUD, preview, timed rollback, confirmation, IPv4/IPv6 |
| 0.3.0 | systemd service inventory, selected APT catalogue/install, selected service controls, bounded journal, UFW enable/disable with rollback |
| 0.4.0 | Read-only Storage/Overview, capacity charts, attached/unmounted inventory, installer progress and package identity verification |

Service administration is admin-only. SSH and control-plane disruption is refused; nginx supports start/stop/restart and boot enable/disable, SSH start/enable only, and UFW engine state is controlled through Safe Apply. Other service units are inventory-only. Packages are restricted to ufw, openssh-server and nginx; no arbitrary commands, package removals or arbitrary sources. For historical planning see [roadmap](docs/ROADMAP.md); future milestones are not shipped capabilities.

## Historical local candidate capabilities (not part of public v0.3.0 at the time)

The owner accepted the previous unpublished local 0.3.1 lab. Those service-discovery and visual improvements are preserved in local 0.3.2:

- **Installed systemd services:** combined name/runtime/load/boot filtering, reversible accessible column sorting, counts and reset. See [installed service filters and sorting](docs/SERVICE_INVENTORY_FILTERS.md) and [Issue #20](https://github.com/mehrdadbahrainy/wallforge/issues/20).
- **Local APT package catalogue:** bounded, admin-only search/page of names, descriptions, installed and candidate versions and verified installed package file evidence; never updates repositories or installs packages. See [catalogue help, prerequisites and limitations](docs/APT_CATALOGUE.md) and [Issue #19](https://github.com/mehrdadbahrainy/wallforge/issues/19).

Existing selected service lifecycle allowlist and default Docker read-only boundary remain unchanged; [#21 opt-in isolated writable lab](docs/DOCKER_LAB_WRITABLE.md) is a separate host-attested experimental mode, with no arbitrary commands or unreviewed installation permissions. See [local candidate version/installation/test checklist](docs/LOCAL_CANDIDATE_0.3.1.md). Previous local 0.3.1 and corrected 0.3.2 were accepted in isolated Windows labs; 0.3.3 was independently accepted locally; 0.3.4 passed distinct actual local acceptance. At that historical candidate checkpoint the latest public release was 0.3.0; the current release is v0.4.0.

Development candidate only: [System information / host Overview (#52)](docs/HOST_OVERVIEW.md) adds an authenticated, read-only scoped CPU, memory, OS, uptime and root filesystem summary. Native and container resource semantics are distinguished; exact installed verification remains pending.

Development candidate only: [#25 selected package metadata race handling](docs/API.md#selected-package-metadata-failure--development-candidate-25-not-shipped) preserves actual service/job status while APT metadata is unavailable, with bounded retry and honest unknown states. No new install permission or public release.

### Accepted local 0.3.2 baseline: verified package transactions (unpublished)

The accepted local 0.3.2 baseline adds installed-package update discovery with single/selected/all-eligible preview ([#32](https://github.com/mehrdadbahrainy/wallforge/issues/32)) and safe installation preview from the local APT catalogue ([#31](https://github.com/mehrdadbahrainy/wallforge/issues/31)), explicit consent, revalidation and server job status. The integrated API, root-owned worker and UI require their own exact artifact and real disposable acceptance; they do not change the accepted 0.3.1 lab or claim a release. See [candidate package transactions help](docs/PACKAGE_TRANSACTIONS_CANDIDATE.md) and [the staged package/service roadmap #34](https://github.com/mehrdadbahrainy/wallforge/issues/34). No arbitrary package commands or unconditional bulk upgrades. Development follow-up [#41](https://github.com/mehrdadbahrainy/wallforge/issues/41) addresses transient read-only service/job/update contention observed during actual local 0.3.2 acceptance; known-busy GET retries only, no mutation replay. It is not part of the accepted local artifact until a new candidate qualifies. [#40](https://github.com/mehrdadbahrainy/wallforge/issues/40) covers the candidate SSH socket-only runtime and firewall-protection regression found during actual Windows acceptance; the corrected exact artifact passed real stop/restart validation and local handoff. Fixed named initial installation for absent UFW/OpenSSH remains separately guarded with explicit consent and signed new-only dependency checks; protected upgrades remain blocked. See [integration/install checklist](docs/LOCAL_CANDIDATE_0.3.2.md) and [APT safety contract](docs/APT_TRANSACTIONS.md).
### Accepted local 0.3.3 stabilization (unpublished)

[Candidate-only agent response allocation-path improvement](docs/AGENT_RESPONSE_ALLOCATION.md) for [#17](https://github.com/mehrdadbahrainy/wallforge/issues/17): bounded cleared buffers and owned JSON results based on measured native allocation stacks. The measured #37/#39 candidate showed lower memory with comparable latency in bounded same-VM trials; Exact #43 current candidate passed real installed/native/comparative qualification locally; prior baseline diagnostic correctly red. See [0.3.3 qualification](docs/LOCAL_CANDIDATE_0.3.3.md). No GC policy, permissions, installed sample or public release changes. Current 0.3.4 development [#45 service journal UX](docs/SERVICE_JOURNAL_UI.md) responds to owner-observed below-fold Logs action; selected allowlist unchanged, readable timezone and visible accessible dialog. 0.3.4 is separately verified locally; no public release.

### Local 0.3.4 integrated usability (locally accepted, unpublished)

Owner-requested improvements: authoritative [structured firewall rule inventory](docs/FIREWALL_RULE_INVENTORY.md) with direct row actions and compact Safe Apply review, [visible selected service journal](docs/SERVICE_JOURNAL_UI.md) with readable local timestamps and bounded entries, [explicit session lifecycle](https://github.com/mehrdadbahrainy/wallforge/issues/50) and [host Overview resource/OS display](docs/HOST_OVERVIEW.md). Preserve existing roles, source authorization, signed package/SSH and timed independent firewall recovery. Rule enable/disable remains a separate guarded feature if durable backend #48 not qualified; no fake toggle. [Installation/qualification](docs/LOCAL_CANDIDATE_0.3.4.md). Exact fresh 0.3.4 locally accepted after real typed rule, journal, session, scoped host resource and package tests; superseded local-only 0.3.3 lab removed after verified handoff, unrelated projects untouched. [Final actual evidence](docs/LOCAL_CANDIDATE_0.3.4.md#final-actual-local-acceptance--2026-12-27). Production and independent audit remain unqualified.

### Local 0.3.5 experimental individual rule lifecycle (unpublished)

[Durable rule lifecycle](docs/RULE_LIFECYCLE.md) is integrated as a separate guarded capability: per-row Disable preserves desired normalized rule/order outside active UFW, Enable restores only exact saved state after server revalidation, Discard explicitly removes only disabled desired state. The global firewall switch is blocked while disabled desired rules exist. Protected, stale, unmanaged and drifted state fail closed. Existing Safe Apply exact preview, confirmation/timer, durable rollback of both UFW and state remain mandatory. No fake toggle, automatic reinsertion or blind destructive action. [Owner action-dialog pattern #63](https://github.com/mehrdadbahrainy/wallforge/issues/63) applies to Firewall and [Services/package action forms](docs/SERVICE_ACTION_MODALS.md) and exact preview/confirmation; no inline action hunting. Owner-approved 0.3.4 test rules remained unchanged during independent qualification; old and diagnostic labs retired only after separately authorized verified replacement, no rule migration. [Local 0.3.5 actual acceptance and qualification](docs/LOCAL_CANDIDATE_0.3.5.md).

### Local 0.3.8 experimental UFW P2A host direction and interfaces (locally and natively verified)

Version-gated incoming/outgoing host rules and optional choice of actual existing interface, exact ifindex-bound identity and typed modal preview/recovery. Outbound TCP/UDP only with both bounded source/destination selectors excluding all management/SSH ports. Legacy incoming any-interface canonical form preserved; unknown/broad/out-of-scope protected. [Qualification](docs/LOCAL_CANDIDATE_0.3.8.md).

### Local 0.3.7 experimental UFW P1 numeric port selectors (locally and natively verified)

Explicit TCP/UDP source (optional) and destination (required) interval lists with at most 15 units per selector, one unit per single port and two per range. Typed canonical matching, version-gated editing, row and modal exact selectors and independent rollback. Source-only and Any multiport remain rejected; legacy single/range canonical rule and all P0 controls remain. [Qualification](docs/LOCAL_CANDIDATE_0.3.7.md).

### Local 0.3.6 experimental UFW P0 protocol selectors (unpublished)

[Version-aware capability model](docs/UFW_CAPABILITIES.md) and [P0 protocol UI](docs/P0_PROTOCOL_UI.md) extend only the validated native UFW 0.36.2-6 path: TCP/UDP explicit single/range, Any single destination port (TCP+UDP only), selected native portless IPv4/v6 protocols where qualified. Reject any+range/list before compiler, keep broad portless TCP/UDP/any and unknown/complex entries protected/read-only. Preserve modal exact preview, confirmation/timer, durable desired state and recovery, role/CSRF/SSH. Legacy bounded TCP/UDP only on unavailable version discovery; no arbitrary protocol numbers or full CLI claim. P1 additional selectors separately planned. [0.3.6 qualification](docs/LOCAL_CANDIDATE_0.3.6.md); existing owner 0.3.5 stayed unchanged during verified independent local P0 acceptance, then was retired by separate authorization; no automatic migration or public release.

## Security priorities

1. WallForge web/API services must run unprivileged and should be accessible only on trusted HTTPS networks.
2. In v0.1, a restricted sudoers policy allows only a native PAM verifier and one read-only UFW status command. A dedicated privileged host agent is required before any host mutation.
3. Firewall writes must have a **host-level rollback mechanism independent of the browser session**; require explicit confirmation.
4. Refuse unsafe modifications of root/system accounts or the last administrative login path.
5. Treat container-published ports as potentially bypassing UFW filtering; show their effective exposure rather than claiming UFW covers them.
6. Never accept arbitrary shell execution, raw sudo commands, or user-supplied executable strings.

## Release policy

We follow SemVer and keep [CHANGELOG.md](CHANGELOG.md) using **Added / Changed / Fixed / Security / Breaking / Known issues**. A release is only marked complete after tests and acceptance criteria pass. No release is asserted until a tagged artifact and release notes exist.

---

## فارسی

**وال‌فورج** یک پروژه متن‌باز برای مدیریت امن فایروال اوبونتو و دسترسی کاربران محلی لینوکس است.

**آخرین نسخه عمومی [۰.۴.۰](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.4.0) در ۳۱ دسامبر ۲۰۲۶ منتشر شد.** آزمون بومی Ubuntu 22.04 و 24.04 LTS x86_64 موفق بود؛ دو آزمون Docker systemd به دلیل محدودیت cgroup میزبان پیش از اجرای برنامه ناموفق ماندند و قبولی محسوب نمی‌شوند. صفحه Storage و خلاصه داشبورد فقط‌خواندنی‌اند؛ ظرفیت فایل‌سیستم ریشه و mountهای پشتیبانی‌شده و دیسک‌های متصل ولی mount‌نشده جداگانه نمایش داده می‌شوند. مراحل نصب و بررسی هویت بسته نیز شفاف‌تر شده‌اند. هیچ عملیات تغییر دیسک اضافه نشده است. بسته امضاشده و `CI-GATES.json` را از صفحه انتشار بررسی کنید.

**نسخه پایه فقط‌خواندنی [0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0) برای نصب بومی Ubuntu 24.04 منتشر شده است.** [راهنمای نصب فارسی](docs/INSTALL.fa.md) را بخوانید؛ این نسخه ممیزی مستقل امنیتی نشده و نباید مستقیما در اینترنت عمومی قرار گیرد.

- رابط کاربری: Angular و TypeScript
- API: ASP.NET Core
- احراز هویت: کاربران لینوکس از طریق PAM، بدون پایگاه داده رمز عبور مستقل
- مجوزها: گروه‌های `wallforge-admin` و `wallforge-viewer`
- اولین هدف: مشاهده وضعیت UFW و کاربران/گروه‌های محلی
- نسخه 0.2.0: تغییر امن قوانین فایروال با بازگشت خودکار در صورت تایید نشدن
- نسخه 0.3.0: مدیریت ایمن سرویس‌ها و بسته‌های منتخب، مشاهده لاگ و فعال/غیرفعال کردن UFW با بازگشت خودکار؛ وضعیت انتشار در [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest)
- قابلیت‌های مدیریت کاربران، کلیدهای SSH و دسترسی sudo در نسخه‌های بعدی

نامزد توسعه (#25، هنوز منتشر نشده): خطای موقت cache بسته‌های منتخب APT باعث حذف فهرست واقعی سرویس‌ها نمی‌شود؛ نسخه نامشخص و وضعیت job نمایش داده شده و نصب تا بازیابی اطلاعات معتبر در رابط غیرفعال است. هیچ مجوز نصب جدید یا اجرای خودکار نصب وجود ندارد.

نامزد محلی منتشرنشدهٔ 0.3.2: پیش‌نمایش نصب بسته‌های واجد شرایط از منابع پیکربندی‌شدهٔ امضاشده، ارتقای یک/چند/همهٔ بسته‌های واجد شرایط، تأیید صریح و اعتبارسنجی دوباره، نمایش وضعیت واقعی و نتیجهٔ مشاهده‌شدهٔ Job. عملیات محافظت‌شده و rollback تضمینی نداریم؛ نصب اولیهٔ ثابت UFW/OpenSSH مسیر جداگانه و محدود دارد. [راهنما](docs/PACKAGE_TRANSACTIONS_CANDIDATE.md). آزمون مستقل نسخهٔ جدید و صلاحیت محیط عملیاتی هنوز لازم است.

برای مشاهده امکانات دقیق هر نسخه، فایل [نقشه راه](docs/ROADMAP.md) را ببینید.


## Development and evidence

- [Current project brief](docs/PROJECT.md)
- [English installation](docs/INSTALL.en.md) and [Persian installation](docs/INSTALL.fa.md)
- [Security model and limits](docs/SECURITY.md), [HTTP API](docs/API.md), [Contributing](CONTRIBUTING.md)
- [Release notes](docs/RELEASE_NOTES_v0.1.0.md), [test report](docs/TEST_REPORT_v0.1.0.md), [CI status](docs/CI_STATUS_v0.1.0.md), [release checklist](docs/RELEASE_CHECKLIST_v0.1.0.md)
- [Roadmap](docs/ROADMAP.md) and [release reconciliation](docs/RELEASE_RECONCILIATION_2026-12-27.md)

[Docker lab read-only inventory (development candidate, #10)](docs/DOCKER_LAB_READONLY.md) documents the candidate-only compatibility scope. Historical RC1 and RC2 Docker laboratory guides are kept separately; use the stable native guide for new installations. Previous release assets and tags are unchanged.

### Candidate: writable isolated Docker lab (not yet released)

See [the capability and security contract](docs/DOCKER_LAB_WRITABLE.md). The published read-only preview and native installer are unchanged.

### 0.3.4 candidate firewall inventory development

See [structured firewall rule inventory](docs/FIREWALL_RULE_INVENTORY.md) for candidate-only typed UFW rows and drift-safe inline actions. Individual rule disable/re-enable remains planned separately; the public v0.3.0 release is unchanged.

### Unreleased UFW protocol capability development (#60 / #61)

See [version-aware UFW capabilities and safety phases](docs/UFW_CAPABILITIES.md). P0 was locally verified; P1 locally and natively verified, hosted prerequisites/baseline red; no claim that unsupported CLI or framework options are available and no change to public v0.3.0 or accepted local version.
