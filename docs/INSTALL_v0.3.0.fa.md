# نصب و ارتقای WallForge 0.3.0

توزیع پشتیبانی‌شده Ubuntu 24.04 LTS x86_64 با systemd است. نصب بسته مستقل نیازمند sudo و اینترنت برای apt است، نه SDK دات‌نت یا Node.js. ابتدا در ماشین مجازی با کنسول بازیابی آزمایش کنید. برنامه را مستقیم روی اینترنت عمومی قرار ندهید. این راهنما برای [ریلیز 0.3.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.0) است؛ اگر صفحه موجود نیست، نسخه هنوز منتشر نشده است.

```bash
mkdir -p ~/wallforge-v0.3.0 && cd ~/wallforge-v0.3.0
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/wallforge-v0.3.0-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/SHA256SUMS.txt
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/INSTALL-v0.3.0.en.md
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/INSTALL-v0.3.0.fa.md
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.3.0/CI-GATES.json
sha256sum --check SHA256SUMS.txt
mkdir bundle && tar -xzf wallforge-v0.3.0-linux-x64.tar.gz -C bundle
cat bundle/SOURCE_COMMIT.txt bundle/VERSION.txt
sudo bash bundle/install-ubuntu.sh
```

در صورت عدم تطابق checksum ادامه ندهید. شناسه commit را با اطلاعات ریلیز و نسخه 0.3.0 تطبیق دهید. `install-ubuntu.sh` برای نصب بومی است و `install.sh` فقط برای آزمایش Docker (بدون عامل تغییر فایروال). ارتقا از 0.1.0 یا 0.2.0 گواهی TLS، کلیدهای نشست و حساب‌های قبلی را حفظ می‌کند. در صورت تغییر فایروال در انتظار تایید، ارتقا را انجام ندهید. نصب‌کننده UFW را فعال نمی‌کند و حساب ورود پیش‌فرض نمی‌سازد. بازگشت خودکار کل نسخه نرم‌افزار تضمین نشده است.

```bash
sudo usermod -aG wallforge-admin YOUR_EXISTING_LOCAL_USER
# برای دسترسی فقط‌خواندنی، wallforge-viewer
sudo systemctl is-active wallforge-api.service wallforge-agent.service wallforge-recovery.timer
sudo systemctl is-enabled wallforge-boot-recovery.service
curl --fail --cacert /opt/wallforge/tls/localhost.crt https://127.0.0.1:5443/api/health
```

سرویس فقط روی loopback و HTTPS در دسترس است. از دستگاه دیگر، با SSH موجود و معتبر می‌توان تونل ساخت: `ssh -N -L 127.0.0.1:5443:127.0.0.1:5443 USER@SERVER`. در مرورگر `https://localhost:5443/` را باز کنید. اثر انگشت گواهی را از مسیر مطمئن بررسی کنید (`openssl x509 -in /opt/wallforge/tls/localhost.crt -noout -dates -fingerprint -sha256`). اعتبار گواهی اولیه ۹۰ روز است و نصب مجدد آن را تمدید نمی‌کند. بررسی TLS را غیرفعال نکنید.

## تغییر ایمن قوانین UFW

۱. مسیر بازیابی مستقل مانند کنسول را آماده کنید. UFW باید از قبل فعال باشد؛ برنامه وضعیت فعال/غیرفعال یا سیاست پیش‌فرض آن را تغییر نمی‌دهد. در زمان تغییر منتظر تایید از مدیریت دستی/همزمان UFW خودداری کنید.
۲. مدیر در صفحه Firewall نوع عملیات ایجاد، جایگزینی یا حذف را انتخاب می‌کند. قوانین ساده ورودی TCP/UDP، با IPv4/IPv6 مشخص، مبدا و مقصد IP/CIDR و بازه پورت قابل پشتیبانی‌اند. قوانین نام‌دار، خروجی، route، وابسته به interface، دارای توضیح یا غیرقابل‌تفسیر دست‌نخورده می‌مانند. پورت‌های SSH/مدیریتی محافظت و همپوشانی قوانین پشتیبانی‌شده رد می‌شود. روی دامنه وسیع حفاظت قطعی نباید فرض شود.
۳. پیش‌نمایش را بررسی و داشتن دسترسی بازیابی را تایید کنید. پس از Apply، از اتصال دیگر، دسترسی موردنظر را بررسی و فقط در صورت موفقیت، تا ۹۰ ثانیه تغییر را تایید کنید. در غیر این صورت Roll back now را بزنید یا اجازه دهید بازگشت خودکار اجرا شود. مدیر دیگری می‌تواند لغو کند اما تایید فقط توسط آغازکننده است.
۴. اگر پاسخ قطع شد وضعیت Pending را بررسی کنید. تایمر مستقل systemd حتی هنگام توقف API و عامل، بازگشت را پیگیری می‌کند؛ در reboot پیش‌تصویر پیش از بارگذاری UFW بازیابی می‌شود و بعد وضعیت واقعی بررسی می‌شود. در صورت خطای بازیابی journal باقی می‌ماند. تغییرات خارجی در بازه انتظار ممکن است با بازگشت بازنویسی شوند؛ از مدیریت همزمان خودداری کنید.

در Activity مدیر می‌تواند ۱۰۰ خلاصه رویداد پایدار اخیر فایروال را ببیند. فایل‌های محدود و متعلق به root در `/var/lib/wallforge-agent/` نگهداری می‌شوند و با رعایت ظرفیت و سلامت دیسک پس از restart و reboot باقی می‌مانند.

## عیب‌یابی و بازیابی مجاز محلی

```bash
sudo systemctl status wallforge-agent.service wallforge-recovery.timer wallforge-api.service --no-pager
sudo journalctl -u wallforge-agent.service -u wallforge-recovery.service -u wallforge-boot-recovery.service --no-pager -n 100
sudo ufw status numbered
```

در صورت نیاز به لغو فوری تغییر تاییدنشده و در دسترس نبودن رابط، مدیر دارای دسترسی **کنسول محلی** می‌تواند ابزار بازیابی نصب‌شده `sudo /usr/bin/python3 -I /usr/local/libexec/wallforge-agent.py --recover-now` را اجرا کند. فقط snapshot موجود و متعلق به root بازگردانده می‌شود. اگر خطا رخ داد، فایل `/var/lib/wallforge-agent/pending.json` را حفظ و journal را بررسی کنید؛ آن را حذف نکنید. خرابی دیسک، کرنل و تغییرات خارجی دلخواه قابل تضمین نیستند. نسخه ممیزی امنیتی مستقل ندارد.

## مدیریت سرویس‌ها
با حساب مدیر وارد بخش Services شوید. وضعیت اجرای سرویس‌های systemd و وضعیت راه‌اندازی خودکار در بوت جداست. بسته‌های منتخب UFW، OpenSSH و nginx به همراه نسخه نصب‌شده و نسخه قابل نصب نمایش داده می‌شوند. عملیات شروع، توقف، راه‌اندازی مجدد و بوت تنها برای nginx مجاز است؛ اگر تنظیمات nginx به پورت مدیریتی وال‌فورج اشاره کند، عملیات اختلال‌زا رد می‌شود. برای SSH فقط شروع و فعال‌سازی بوت؛ برای UFW از عملیات امن Firewall Safe Apply استفاده کنید. سایر سرویس‌ها فقط قابل مشاهده هستند. نمایش ۵۰ رکورد محدود لاگ سرویس‌های منتخب فقط برای مدیر است؛ احتمال باقی ماندن داده حساس وجود دارد. نصب بسته‌های منتخب به شکل غیرهمزمان از مخازن تنظیم‌شده و امضاشده اوبونتو انجام می‌شود و ممکن است سرویس شبکه را فعال کند. وضعیت را پس از Refresh بررسی کنید. حذف بسته، دستور دلخواه یا توقف سرویس‌های حیاتی مجاز نیست. برای UFW پیش‌نمایش، تایید دسترسی بازیابی و بازگشت خودکار لازم است.
