# Verified package installation and updates — local development candidate

**Status:** proposed local 0.3.2 development scope ([#31](https://github.com/mehrdadbahrainy/wallforge/issues/31), [#32](https://github.com/mehrdadbahrainy/wallforge/issues/32)). This frontend branch is based on the owner-accepted, unpublished local 0.3.1 code; the new package API/agent and actual transaction qualification are separate integration steps. No 0.3.2 public release, version bump, production deployment, or change to the user's accepted 0.3.1 instance is implied. Public stable remains 0.3.0. See the [package and service module epic #34](https://github.com/mehrdadbahrainy/wallforge/issues/34) for staged future maintenance; v0.4.0 retains users/groups.

## Services and packages are separate

Open **Services** as an authorized administrator. The installed systemd table continues to report runtime/load/boot states and existing allowlisted service actions. Use **Package updates** or **APT catalogue** jump links to navigate to separate in-page panels. Returning preserves the selected view and fixed desktop shell; on mobile the page scrolls normally. A package is not necessarily a running service.

### Installed updates

Choose **Check available updates**. This only inspects the server's own configured local metadata; it never runs repository refresh, downloads or installs. The page shows installed and candidate versions, count, observed time, eligible/blocked status and reason. Name search and page navigation inspect bounded pages. Missing/unavailable metadata is not an empty or successful list; refresh explicitly when appropriate.

- Select one eligible package via its **Preview update**, or check multiple entries across pages (maximum 100). **Select eligible on this page** does not include other pages. Clearing/searching resets the selection.
- **Preview all eligible updates** asks the server for eligible updates across the installed inventory, not merely the current search/page. Protected/held/pinned/unsafe entries and blocked dependency graphs are not indiscriminately upgraded. The exact requested subset and explicitly excluded entries are visible; a blocked preview cannot be confirmed.
- Read-only environments can inspect update metadata only where supported, never preview/apply a mutation. Viewers do not gain access to Services/package administration.

### Catalogue installation

Browse/search the existing local APT catalogue. A displayed candidate or package ownership evidence is not permission or proof of installation safety. In authorized native or host-attested writable lab mode, a known not-installed package with a reported candidate offers **Preview install**. Unknown installed state/no candidate is explicitly unavailable; installed packages link to updates. The previous selected-package panel also routes its install affordance through the new shared preview. No immediate install, arbitrary package command, unrestricted repository source or new install privileges are offered by the catalogue listing.

## Plan, explicit consent and job status

A preview is read-only. The server validates eligible packages, candidate versions, signed configured source policy, dependency impact, protected services and risk. The preview shows exact requested packages and dependencies (install or upgrade), current/candidate version, origin, download and disk estimates (unknown if unavailable), blocked/excluded reasons, service start/restart/maintainer-script warning and expiry. Unsupported removals, unverified/unsafe dependencies, held/pinned or critical/protected conditions are not accepted by the general plan. Do not treat skipped entries as changed.

Review the entire exact plan, then explicitly tick the acknowledgment before **Confirm package changes** is enabled. Expired, blocked, malformed, conflicting or unavailable status cannot be confirmed. The server revalidates the plan at confirmation; if the plan changes, create a fresh preview rather than applying stale data. If confirmation response is interrupted, check current job status before retrying—do not submit blindly.

Job status is actor-bound, retrieved from the server on entering the page and refreshed while queued/running. There is no fabricated percentage, background auto-confirm, cancellation, automatic dependency repair or APT rollback. A successful job response is not a guarantee of application health; refresh and verify actual installed versions/service state. Failed or interrupted jobs require local inspection; package maintainer scripts may alter configuration/start or restart services. Do not interrupt the host during a running job.

## Qualification

The package transaction backend is under development; this branch exercises actual Chromium with synthetic API contracts and does not itself execute real apt mutation. Exact integrated native VM and fresh disposable Windows Docker, signed source/candidate/plan and revalidation, concurrency/protected service/CSRF/RBAC tests, result audit, failure/expiry/recovery/resource tests and pre-production/security criteria are required. Independent audit #7, representative pre-production #11, native memory #17, strict Linux Docker qualification and broader package/service roadmap #34 remain distinct. No claim of production readiness or release.

## فارسی

**نامزد توسعهٔ پیشنهادی محلی 0.3.2، هنوز منتشر یا نصب نشده:** در Services، جدول واحدهای نصب‌شده systemd با وضعیت اجرا/Load/Boot از بخش «Installed package updates» و «APT package catalogue» جداست. از لینک‌های درون‌صفحه به بخش موردنظر بروید. فهرست به‌روزرسانی با نسخه فعلی و کاندید و دلیل منع، فقط cache محلی را می‌خواند. یک یا چند بستهٔ واجد شرایط را انتخاب کنید (تا ۱۰۰) یا «Preview all eligible updates» برای مجموعهٔ واجد شرایط کل نصب‌شده، نه فقط صفحهٔ فعلی. موارد منع/حفاظت‌شده و dependencyهای ناامن باید صریح باشند؛ همهٔ بسته‌ها بدون قید ارتقا نمی‌یابند.

در کاتالوگ، برای بستهٔ نصب‌نشده با کاندید معلوم و فقط حالت دارای مجوز، «Preview install» را بزنید؛ عملیات مستقیم یا مجوز نصب عمومی نیست. برنامهٔ APT ابتدا دقیقاً بسته‌های درخواستی و dependency، نسخه‌ها، منبع، حجم دانلود و دیسک (اگر نامعلوم، همین گزارش شود)، ریسک restart سرویس، موارد منع و تاریخ انقضا را نشان می‌دهد. فقط بعد از بررسی و تیک تأیید صریح امکان تأیید دقیق وجود دارد؛ سرور دوباره اعتبارسنجی می‌کند. در خطا/تعارض/انقضا، پیش‌نمایش تازه لازم است. وضعیت Job واقعی از سرور، بعد از برگشت به صفحه نیز خوانده می‌شود؛ درصد ساختگی، لغو/rollback تضمینی apt، تعمیر خودکار یا retry کور نداریم. نتیجهٔ موفق Job جای بررسی وضعیت نصب و سرویس را نمی‌گیرد. محیط read-only و نقش viewer اجازهٔ تغییر ندارند. این قابلیت تنها بعد از یکپارچه‌سازی و آزمون واقعی ایزوله قابل پذیرش محلی است؛ نسخهٔ عمومی 0.3.0 و نامزد پذیرفته‌شدهٔ 0.3.1 دست‌نخورده هستند.
