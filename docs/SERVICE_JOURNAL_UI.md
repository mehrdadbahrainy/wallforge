# Selected service journal UX — next development, not installed or released

[Issue #45](https://github.com/mehrdadbahrainy/wallforge/issues/45) records real owner feedback in accepted local 0.3.3: clicking Logs beside UFW/OpenSSH/Nginx fetched the data yet rendered it below approximately 150 installed-unit rows; timestamps were raw microseconds. The current installed 0.3.3 and public 0.3.0 are unchanged.

## Use in this candidate

- In Services > Selected packages, use the specific service Logs control. The journal panel opens immediately, above the long table, with a service name, Close action, and visible loading state. Keyboard focus starts on Close, stays inside the panel, and Escape/Close returns focus to the initiating control (or the Services heading if the control no longer exists).
- Latest 50 entries from the selected allowed unit only. The native microseconds-since-epoch time becomes human-readable browser local time with timezone/offset; invalid times explicitly say Time unavailable. Message text wraps, even long tokens. Filter loaded messages (not a new server search); count reflects the loaded bounded window. Refresh/Retry are read-only and use the existing bounded GET coordination. Empty, unavailable or invalid response is explicit, never a false successful empty state. Closing or navigating cancels queued/active read and prevents stale journal data.
- Only `ufw.service`, `ssh.service`, and `nginx.service` via existing authorized selected-package contract. Read-only and viewer roles have no journal action. No arbitrary unit, query, export, upload, new authorization or changed server operation. Sensitive content may remain; review locally without external copying.

Qualification: exact build/unit/actual Chromium desktop/mobile with 150 inventory rows, bound and timestamp validity, keyboard/focus restoration, loading/empty/error/retry, filter and wrap, cancellation/late response, role/mode and selected unit; preserve existing native/180 lifecycle/resource gates. Synthetic browser evidence is not a real installed host journal acceptance. No deployed change without coordination, no public release/production.

## فارسی

در نمونه فعلی نامزد محلی 0.3.3، دکمه Logs داده را دریافت می‌کند اما پایین فهرست طولانی سرویس‌ها نمایش می‌دهد. نامزد توسعهٔ بعدی بلافاصله پنجرهٔ خواندن لاگ همان سرویس را نمایش می‌دهد: حداکثر ۵۰ رکورد، زمان خوانا با منطقهٔ زمانی مرورگر، جست‌وجوی فقط دادهٔ بارگذاری‌شده، وضعیت بارگذاری/خالی/خطا و Retry، بستن با Escape و بازگشت فوکوس. فقط سرویس‌های مجاز قبلی و بدون مجوز، عملیات یا ارسال جدید. نمونهٔ فعلی و نسخهٔ عمومی تغییر نکرده‌اند.
