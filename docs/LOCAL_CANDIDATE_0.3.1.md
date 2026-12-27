# Local WallForge 0.3.1 development candidate — plan and acceptance

**Status: unpublished; exact local Windows and native VM acceptance passed; full qualification incomplete.** See [exact acceptance and artifact provenance](LOCAL_CANDIDATE_0.3.1_ACCEPTANCE.md). Latest public stable release remains [v0.3.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.0), immutable. Do not present this source or candidate package as a new public release. The product owner requested a better local test version; no production installation or automatic publication is authorized. The next feature roadmap v0.4.0 remains local users/groups.

## Scope of combined candidate

- Owner accepted the #18 visual redesign: reusable design system, fixed desktop shell, main pane outer-right scroll, compact dark responsive controls, sticky table context.
- #20 Installed service search, runtime/load/boot filters and deterministic accessible sorts. See [help](SERVICE_INVENTORY_FILTERS.md).
- #19 Admin-only local APT package catalogue, bounded browse/search and installed/candidate/service evidence; the listing is read-only and does not issue downloads or repository refresh. See [help](APT_CATALOGUE.md).
- #21 opt-in isolated writable Ubuntu Docker lab is a separate experimental capability. The exact local candidate passed fresh isolated Windows acceptance; standard Docker remains read-only. This does not authorize public merge, production or release. No host configuration changes, no broad package installs or privilege widening. Native supported controls and protection remain as documented.
- #25 scoped transient native APT metadata handling is in this candidate and actual selected installation passed in native and Windows lab; preserve the observed prior failure and continuing qualification. Do not mask errors or treat unknown as not installed. #17 intermittent native process-memory, #11 production-like qualification, and #7 independent security audit remain open.

## Version and artifact contract

1. API csproj, health version/channel, frontend package and lock root, UI candidate label and candidate-only archive filename/VERSION.txt use 0.3.1. VERSION is the metadata contract; ops/check-version.py verifies manifests/UI before packaging. Previously published 0.3.0 documentation/assets and publisher exact version/approval guards remain untouched.
2. Assert matching application and frontend manifest/lock versions; candidate workflow packages once and records exact PR synthetic source SHA, version, SHA256SUMS. Download exact archive for all qualification jobs; verify checksums and embedded version/source. Preserve upgrade test from historical v0.1.0 and verify candidate health 0.3.1 after upgrade.
3. No public release workflow/new tag, no main merge. Candidate artifact may be used only for fresh isolated local test under explicit scope. Never advertise production readiness from a candidate UI/build pass.
4. Update README, current install/help/feature/API docs, design system, changelog, roadmap/status, and external project decision/history with exact commit/CI/candidate provenance and limitations. Historical v0.3.0 release notes/install guides remain stable references; version-specific current candidate guide must distinguish verified from planned.

## Requalification checklist

- Exact unit/type/build, existing role/authorization/CSRF/recovery, actual Chromium installed inventory/filter/sort and package discovery, keyboard link between two separate views, 1920/1101 and 390/320 shell geometry, resource/latency thresholds unchanged. Test all deployment modes and catalogue install support derived only from qualified capability plus existing allowlist.
- Exact candidate native installer, actual systemd/service/UFW controls, native package lifecycle and bounded journal, command/role/boot protection, independent recovery timer, API/agent stop/reboot tests, native resource qualification; strict Docker validator includes real systemd private cgroup and isolated writable prerequisites. No weakened checks or hidden environment failures.
- Fresh isolated actual Windows Docker local acceptance, separately distinguish unavailable native/runner/production tests. Prior stable local instances remain untouched; new candidate accepted by owner, exact UI screenshot/evidence and health version verified.
- Report all failed/blocked tests and retain diagnostic samples (especially native #17, #25 and any UFW issue). Native/bare-metal/production readiness require their own criteria; no independent audit or leak-free assertion.

This checklist describes the intended integrated candidate, not an assertion that all steps passed.

## Isolated local install usage (after exact candidate is verified)

Obtain the exact **unpublished CI artifact** `wallforge-candidate-unpublished` from its verified PR run; do not download the public 0.3.0 package expecting 0.3.1 features. Inside the artifact ZIP verify the exact inner SHA-256 against the independently provided value and SHA256SUMS.txt before extracting. Check archive `VERSION.txt` = 0.3.1 and `SOURCE_COMMIT.txt` matches the reported exact PR synthetic commit. If any mismatch, stop. The file is `wallforge-v0.3.1-linux-x64.tar.gz`; it is not a public release.

Choose only a new disposable local environment: default read-only lab for viewing; experimental opt-in [isolated writable lab](DOCKER_LAB_WRITABLE.md) for controlled local qualification, with host attestation and trusted Docker prerequisites. Do not mount host filesystem/network/socket or weaken security profiles. Use a fresh loopback port not used by current tests (the existing 5743/5843/5943 instances must be preserved). Native use first requires an independently recoverable isolated Ubuntu VM; stable production is out of scope. Use only a verified exact candidate package/installer, and stop if prerequisites fail.

Use an authorized local Ubuntu account; the launcher may provision a disposable test admin as documented. Verify HTTPS using the actual public certificate/known fingerprint, then check /api/health returns status ok, version 0.3.1, channel local-candidate. The UI also says local candidate. Before testing any write, review the indicated mode and protected controls; only attested writable or native qualified paths allow existing selected operations. Confirm live user acceptance separately.

**فارسی:** نسخهٔ آزمایشی محلی 0.3.1 هنوز منتشر نشده و مناسب سرور عملیاتی تأیید نشده است. فقط بستهٔ CI دقیق با SHA-256 و SOURCE_COMMIT تأییدشده را در محیط جداگانه و قابل حذف نصب کنید؛ نسخه عمومی 0.3.0 را به اشتباه به جای نامزد نگیرید. VERSION.txt باید 0.3.1 و health شامل status=ok، version=0.3.1، channel=local-candidate باشد. حالت Docker عادی فقط خواندنی است؛ مسیر writable آزمایشی فقط در صورت attestation معتبر و دسترسی ایزولهٔ میزبان. پورت مستقل و loopback، گواهی معتبر از مسیر مطمئن، و حساب مجاز محلی. تغییر سرویس/فایروال فقط در محیط آزمایشی، بدون تغییر دسترسی‌های میزبان یا نسخه‌های قبلی. در صورت عدم تطابق یا خطای پیش‌نیاز، ادامه ندهید.
