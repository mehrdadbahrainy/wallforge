# WallForge 0.4.0 Storage — candidate contract

For admin and viewer on supported native Ubuntu, Storage displays the OS root filesystem first, distinct local mounted filesystems, observed aliases, other mount types with explicit unavailable capacity, and attached block devices including unmounted, partition, mapped and underlying topology. No device management or arbitrary path input is provided. Neither capacity sums nor per-alias quotas are inferred. Docker/restricted mode does not infer host disk inventory.

Capacity is sampled from fixed mount inventory and fixed stat invocation as the existing unprivileged API service. A filesystem is measured only if the host and protected service mount namespaces agree. Masked/stacked, unsupported, network and inaccessible mounts are not measured; virtual mounts are counted separately. Unknown, changed topology and bounded sampling failures are explicit, not zero. Raw disk capacity is not interchangeable with filesystem usage. Device mount state means observed direct mount, related block topology, no mount observed or unknown, not a claim that a device is safe to format. Total = used + free; free = available + reserved/unavailable; bytes are displayed in binary units. Inodes are shown when measurable. No host storage mutations, shell, arbitrary arguments, mount options or remote share credentials are exposed.

The API is a fixed authenticated GET /api/host/storage, query strings rejected; no new privileged commands or permissions. Per-read mount/device/probe bounds (2048 mount entries, 512 devices, 128 local probes, four-second collection budget) fail closed; concurrent samples return 429. Refresh is manual after initial page entry and does not keep a session alive.

The Ubuntu installer now explains fixed phases and emits a periodic elapsed heartbeat on APT while preserving command arguments, error status, and existing safe-upgrade rules. The embedded build source SHA is exposed in health when available. “Versioned build” is intentionally neutral; independently verify the official release, checksum, attestation and CI gate evidence. This candidate document is not a publication or production approval.

## خلاصه فارسی

صفحه Storage فهرست فایل‌سیستم‌های نصب‌شده (از جمله ریشه سیستم‌عامل) و دستگاه‌های ذخیره‌سازی، پارتیشن‌ها و ارتباط آن‌ها را نشان می‌دهد. نمودار برای هر فایل‌سیستم قابل‌اندازه‌گیری ظرفیت کل، مصرف، فضای آزاد، فضای قابل‌استفاده و رزرو را جدا می‌کند. دستگاه‌های دیده‌شده بدون mount هم قابل مشاهده هستند، ولی مصرف آن‌ها حدس زده نمی‌شود. اطلاعات مجازی، شبکه‌ای یا غیرقابل‌دسترسی با محدودیت مشخص نمایش داده می‌شوند. در محیط Docker کل دیسک میزبان حدس زده نمی‌شود. این صفحه فقط خواندنی است؛ عملیات فرمت، پارتیشن‌بندی، mount یا حذف ندارد. اطلاعات و وضعیت لایه‌های یک دیسک نباید با یکدیگر جمع شوند.

نصاب مراحل و زمان انتظار را نشان می‌دهد و در صورت خطا کد خروج را حفظ می‌کند. عنوان versioned build به معنی انتشار رسمی یا تأیید اصالت نیست. پیش از نصب، صحت بسته و منبع را از انتشار رسمی و مستندات بررسی کنید.
