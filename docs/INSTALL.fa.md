> نامزد آزمایشی منتشرنشدهٔ 0.3.8 برای P2A جهت ورودی/خروجی میزبان و رابط موجود: [معیارهای پذیرش](LOCAL_CANDIDATE_0.3.8.md). آزمون واقعی Native و Windows ایزوله موفق شد (۲۱ از ۲۴ job؛ دو مانع آغاز cgroup میزبان و آزمون مقایسه‌ای نسخه پایه تاریخی مطابق گزارش). نمونهٔ 0.3.7 فقط پس از پذیرش جایگزین حذف شد. نسخهٔ عمومی پایدار v0.3.0 و محیط عملیاتی تأیید نشده است. [شواهد و SHA-256 دقیق](LOCAL_CANDIDATE_0.3.8.md).

> سابقهٔ نامزد آزمایشی منتشرنشدهٔ 0.3.7 برای مرحله P1 پورت‌های مبدأ و مقصد: [معیارهای پذیرش](LOCAL_CANDIDATE_0.3.7.md). آزمون واقعی Windows و Native موفق؛ نمونهٔ قبلی حین آزمون دست‌نخورده بود و نمونهٔ 0.3.7 پس از پذیرش 0.3.8 حذف شد. نسخهٔ عمومی پایدار v0.3.0 و محیط عملیاتی تأیید نشده است.

> نامزد آزمایشی محلی منتشرنشدهٔ 0.3.6 برای مرحله P0 پروتکل‌ها: [نصب و معیارهای پذیرش](LOCAL_CANDIDATE_0.3.6.md). نسخهٔ دقیق 0.3.6 در Windows Docker ایزوله تأیید محلی شد و نمونهٔ قبلی فقط بعد از پذیرش جایگزین با مجوز حذف شد. اجرای مجدد Native browser صرفاً اصلاح تست جداگانه است. نسخهٔ عمومی پایدار v0.3.0؛ محیط عملیاتی تأیید نشده است.
> راهنمای آخرین نسخه منتشرشده: [v0.3.0](INSTALL_v0.3.0.fa.md).

# راهنمای نصب WallForge v0.1.0 روی اوبونتو

نسخه پایدار [0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0) در ۵ دسامبر ۲۰۲۶ UTC منتشر شده است. نیازمندی: Ubuntu 24.04 LTS با معماری x86_64، systemd به عنوان PID 1 (خارج از Docker)، sudo و اتصال اینترنت برای وابستگی‌های apt. نصب SDK دات‌نت و Node.js لازم نیست. برای نصب نخست از ماشین مجازی قابل بازیابی استفاده کنید.

برای نصب نسخه جدید دارای Safe Apply، [راهنمای نسخه 0.2.0](INSTALL_v0.2.0.fa.md) و وضعیت واقعی [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest) را بررسی کنید. این راهنما مخصوص نسخه فقط‌خواندنی 0.1.0 است.

## دانلود و نصب
بسته نصب را دریافت کنید، نه فایل‌های Source code گیت‌هاب.

```bash
mkdir -p ~/wallforge-v0.1.0
cd ~/wallforge-v0.1.0
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/wallforge-v0.1.0-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/SHA256SUMS.txt
sha256sum --check SHA256SUMS.txt && \
mkdir bundle && \
tar -xzf wallforge-v0.1.0-linux-x64.tar.gz -C bundle && \
test "$(cat bundle/SOURCE_COMMIT.txt)" = '8bb2bcb967862976676439cd8edf02fa158d9dcd' && \
sudo bash bundle/install-ubuntu.sh
```

SHA256 مورد انتظار: `a7700c212fd3476c2a6fc29660463e23d6989c2d8526591d453659f798a79be6`. در صورت عدم تطابق ادامه ندهید. فایل `install-ubuntu.sh` مخصوص میزبان بومی است و `install.sh` برای آزمایش Docker. نصب‌کننده سرویس systemd، حساب غیرتعاملی wallforge-api و گروه‌های WallForge، تنظیم PAM و sudoers محدود را ایجاد می‌کند؛ حساب ورود پیش‌فرض یا رمز عبور نمی‌سازد و UFW را تغییر نمی‌دهد.

## ورود و بررسی سلامت
به جای YOUR_USERNAME نام حساب محلی غیرسیستمی با UID حداقل 1000 و رمز معتبر را قرار دهید. برای کاربر فقط‌خواندنی بدون مشاهده ممیزی، به جای wallforge-admin از wallforge-viewer استفاده کنید.

```bash
id YOUR_USERNAME
sudo usermod -aG wallforge-admin YOUR_USERNAME
sudo systemctl is-enabled wallforge-api.service
sudo systemctl is-active wallforge-api.service
curl --fail --show-error --cacert /opt/wallforge/tls/localhost.crt \
  https://127.0.0.1:5443/api/health
```

انتظار: سرویس enabled و active و پاسخ health شامل status=ok و version=0.1.0 باشد. نشانی https://localhost:5443/ را روی میزبان باز کنید. هر دو نقش تنها اطلاعات را می‌خوانند؛ admin گزارش ممیزی اخیر را هم می‌بیند. حذف عضویت گروه در درخواست بعدی اعمال می‌شود. حساب root یا سیستمی نمی‌تواند وارد شود.

## امنیت TLS و دسترسی از راه دور
سرویس فقط روی 127.0.0.1:5443 گوش می‌دهد. گواهی خودامضای localhost/127.0.0.1، ۹۰ روز اعتبار دارد و خودکار تمدید نمی‌شود؛ نصب مجدد آن را حفظ می‌کند. ابتدا اثرانگشت عمومی را از مسیر مطمئن بررسی کنید، سپس تنها در مرورگر موردنظر اعتماد کنید؛ اعتبارسنجی TLS را غیرفعال نکنید و کلید خصوصی را انتقال ندهید.

```bash
openssl x509 -in /opt/wallforge/tls/localhost.crt -noout -subject -dates -fingerprint -sha256
```

در صورت وجود SSH از قبل، برای اتصال از رایانه دیگر:

```bash
ssh -N -L 127.0.0.1:5443:127.0.0.1:5443 YOUR_SSH_USER@SERVER
```

گواهی عمومی را از مسیر SSH مطمئن دریافت و اثرانگشت را تطبیق دهید. در رایانه خود https://localhost:5443/ را باز کنید؛ پورت 5443 را در اینترنت عمومی باز نکنید.

## عیب‌یابی و نگهداری

```bash
sudo systemctl status wallforge-api.service --no-pager
sudo journalctl -u wallforge-api.service -n 100 --no-pager
sudo visudo -cf /etc/sudoers.d/wallforge
sudo ufw status numbered
sudo systemctl restart wallforge-api.service
```

401: رمز، وضعیت حساب محلی و گروه را بررسی کنید. 403 برای ممیزی viewer طبیعی است. 429: حداقل یک دقیقه صبر کنید. خطای TLS: اعتبار گواهی و نام و اعتماد را بررسی کنید. نصب مجدد همان بسته سرویس را راه‌اندازی مجدد می‌کند و راهکار برگشت بین نسخه‌ها نیست. برای توقف و غیرفعال‌کردن شروع خودکار: `sudo systemctl disable --now wallforge-api.service`. داده‌ها و فایل‌ها باقی می‌مانند. گزارش ممیزی داخلی حافظه‌ای است و با restart پاک می‌شود؛ ماندگاری journal به تنظیمات میزبان وابسته است.

[راهنمای کامل فارسی همراه ریلیز](https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0/INSTALL-v0.1.0.fa.md) و [شواهد آزمون](CI_STATUS_v0.1.0.md) را ببینید. ممیزی امنیتی مستقل انجام نشده است. [راهنمای تاریخی RC2](INSTALL_v0.1.0-rc.2.fa.md) فقط برای آزمایش Docker نگه داشته شده است.

برای نسخهٔ آزمایشی منتشرنشده و شرایط اجرای Docker با قابلیت تغییر تنظیمات، [قرارداد محیط ایزوله](DOCKER_LAB_WRITABLE.md) را ببینید. نصب‌کنندهٔ بومی همچنان کانتینر را رد می‌کند.
