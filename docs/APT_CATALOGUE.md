# Dynamic APT package catalogue — development candidate

**Status:** source candidate for [#19](https://github.com/mehrdadbahrainy/wallforge/issues/19), owner-accepted local 0.3.1 baseline, preserved in local integrated 0.3.2 candidate, not in the published 0.3.0 archive. Version metadata is local candidate only; no public publication is implied. Existing released install guides and tags remain immutable.

## Use

In Services, the installed systemd table shows actual runtime/load/boot states. The separate **APT package catalogue** lists described package records from the configured **local** APT cache, even when systemd inventory cannot be read in a disposable Docker lab. Click Browse packages (or enter a package-name substring and Search); pages are limited to 20 in the UI (API maximum 25). Previous/Next use a generation-bound lexical cursor. Refresh local results starts a new query; it does not refresh repositories.

- Installed version is local `apt-cache policy` metadata; a candidate is APT's selected version, not a guarantee of download, dependency resolution, freshness or safe installation.
- "No candidate", "Not installed" and "Unknown" are distinct observations. Local package indexes must be present; absent, unreadable, malformed or over-budget data reports unavailable, not an empty success.
- Package name and short description come from local package metadata. Search is literal package-name substring (case-insensitive ASCII letters, digits, dot, plus and hyphen; max 64). Never enter a shell command or regex.
- For an installed package, only directly listed `.service` files in dpkg's own systemd unit-file paths are ownership evidence (up to 12 shown), not proof of running service state. A package without a listed unit may still influence services indirectly. **Uninstalled candidate service relationships are unknown unless verified local Contents evidence is available; this candidate does not inspect or fetch Contents, and never infers names.**
- The separate installation column does not confer permission. In local 0.3.2 native/attested writable mode, a known absent package with a candidate can request a [reviewed APT plan](PACKAGE_TRANSACTIONS_CANDIDATE.md); the catalogue GET itself never installs anything. The historical `installationSupported` flag refers to the selected allowlist, not general eligibility. Fixed UFW/OpenSSH initial installs have an explicitly named separate guarded path; general preview can block protected packages. Default read-only Docker and restricted mode cannot mutate.

## Cache and resource safety

The API runs as the existing unprivileged user, using fixed `apt-config shell`, `apt-cache --names-only search`, `apt-cache policy` and `dpkg-query -L` command argument vectors. Only validated package names emitted by metadata are passed to policy/dpkg. APT cache writes disabled for these reads; no `apt update`, source modification, package download/install/removal/upgrade, network search, root fallback, host mounts or privileged socket. Existing native systemd installer and root action allowlist remain unchanged. The catalogue is usable in the explicitly enabled read-only Docker container independently of systemd.

The request validates query/cursor/page size, snapshots local index metadata and dpkg status timestamp, rejects changed generation while paging, scans search output to retain only a bounded page+1 (not an in-memory repository), and caps each output: search 32 Mi characters, smaller queries 256 Ki characters, line size 8192 chars. Configured list directory observation caps entries at 2048. One concurrent catalogue read; authorized requests only, maximum 12 reads per ten seconds. Deadline 15 seconds; `prlimit` caps each child virtual address space to 512 MiB, CPU time to 8 seconds, descriptors to 128. On resource/error limits it reports unavailable and never claims complete results. Index file mtimes are observed, not the last successful refresh time or guarantee of freshest repository versions.

## Troubleshooting

- 401/403: log in with an authorized admin account; viewer has no catalogue access.
- 400: valid literal package query and page size/cursor required.
- 409: local cache changed, or another search is running. Start a fresh search.
- 429: wait ten seconds; do not lower limits.
- 503: local APT metadata absent or inaccessible, missing fixed tools (`apt-config`, `apt-cache`, `dpkg-query`, `prlimit`), timeout/output limit or corrupted metadata. Narrow query, or have an authorized administrator inspect/refresh local APT outside WallForge on a recoverable environment. Do not mount a host bus or bypass installer guards to repair the list.

Read-only lab qualification, independent audit [#7](https://github.com/mehrdadbahrainy/wallforge/issues/7), representative pre-production acceptance [#11](https://github.com/mehrdadbahrainy/wallforge/issues/11), and native memory stability [#17](https://github.com/mehrdadbahrainy/wallforge/issues/17) remain distinct. Passing catalogue tests never authorizes production installation or guarantees memory-leak absence.

## فارسی

**نامزد توسعه، هنوز منتشر نشده:** کاتالوگ بسته‌های APT در بخش سرویس‌ها از جدول واحدهای نصب‌شده systemd جداست. بسته‌ها از cache محلی مخازن تنظیم‌شده سرور، با نام/توضیح کوتاه، نسخه نصب‌شده، کاندید و شواهد محلی ارتباط با سرویس نمایش داده می‌شوند. جست‌وجو فقط نام بسته است و هر صفحه حداکثر ۲۰ رکورد در رابط دارد. مشاهده کاندید به معنای موجودی تضمینی، نصب‌پذیری ایمن یا سرویس فعال نیست. رابطه فایل سرویس برای بسته نصب‌شده فقط از فهرست فایل dpkg ثبت می‌شود؛ اگر شواهد محلی تاییدشده برای بسته نصب‌نشده نداریم، «نامشخص» نمایش داده می‌شود. هیچ Contents تازه‌ای دریافت نمی‌شود.

مرور و تازه‌سازی فقط cache محلی را می‌خواند، هیچ `apt update`، نصب/دانلود/حذف یا تغییر مخزن، شبکه و دسترسی root جدید ندارد. تاریخ فایل‌های index نشان‌دهنده زمان مشاهده/تغییر فایل است، نه زمان قطعی آخرین refresh. نبود یا خرابی cache و گذشت از بودجه ایمنی با پیام عدم دسترسی از فهرست واقعاً خالی جدا می‌شود. فقط admin مجاز است. قابلیت نصب مجاز قبلی در پنل بسته‌های منتخب بومی (ufw/OpenSSH/nginx) مستقل است و کاتالوگ مجوز نصب عمومی نمی‌دهد؛ Docker عادی فقط خواندنی باقی می‌ماند؛ آزمایش جداگانهٔ writable با attestation معتبر فقط عملیات از پیش مجاز را می‌شناسد. نسخه عمومی 0.3.0 تغییر نکرده؛ نسخهٔ محلی نامزد 0.3.1 هنوز صلاحیت تولید یا انتشار ندارد.

**Navigation in the integrated candidate:** choose APT package catalogue at the service panel header or Go to catalogue in the sticky installed-unit controls; Back to service inventory returns to the service section without clearing either view. No new installation permissions.

**Integrated deployment compatibility:** listing is read-only for native, standard explicitly enabled read-only Docker lab and host-attested opt-in writable lab. Restricted, missing-attestation or conflicting flags are denied. InstallationSupported only identifies the existing allowlist in modes already permitted to mutate; it is not an install control or an expansion of the allowlist. Writable lab acceptance is still separate.

Local 0.3.2 candidate: [installation and updates UX](PACKAGE_TRANSACTIONS_CANDIDATE.md) · [signed source and worker safety](APT_TRANSACTIONS.md) · [qualification](LOCAL_CANDIDATE_0.3.2.md).
