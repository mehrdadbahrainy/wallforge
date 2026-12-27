# نسخه تاریخی RC2، فقط آزمایش Docker

برای نصب نسخه پایدار روی میزبان بومی، [راهنمای فعلی](INSTALL.fa.md) را بخوانید.

# راهنمای نصب و راه‌اندازی وال‌فورج RC2

نسخه آزمایشی فقط‌خواندنی [v0.1.0-rc.2](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0-rc.2) در ۴ دسامبر ۲۰۲۶ منتشر شد. بسته فقط برای محیط آزمایشی Docker روی Ubuntu 24.04 معماری x86_64 است؛ روی میزبان مستقیم نصب نکنید و در اینترنت عمومی قرار ندهید. برای بسته آماده نیازی به SDK دات‌نت یا Node نیست.

## دریافت و اعتبارسنجی
```bash
mkdir -p wallforge-rc2 && cd wallforge-rc2
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0-rc.2/wallforge-local-preview-linux-x64.tar.gz
curl -fLO https://github.com/mehrdadbahrainy/wallforge/releases/download/v0.1.0-rc.2/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
mkdir bundle
tar -xzf wallforge-local-preview-linux-x64.tar.gz -C bundle
```
هش مورد انتظار: `593312bfd6e833501595eff0fec9494e753f50c99ec745df626a7b6a5a00364b`. در صورت عدم تطابق ادامه ندهید.

## نصب و اجرا
روی میزبان آزمایشی دارای Docker:
```bash
docker run -d --name wallforge-rc2 --cap-add NET_ADMIN \
  -p 127.0.0.1:5443:5443 -v "$PWD/bundle:/bundle:ro" \
  ubuntu:24.04 sleep infinity
docker exec -it wallforge-rc2 bash /bundle/install.sh
docker exec -d wallforge-rc2 bash /opt/wallforge/start.sh
docker cp wallforge-rc2:/opt/wallforge/tls/localhost.crt ./localhost.crt
curl --cacert localhost.crt https://localhost:5443/api/health
```
هنگام درخواست رمز، برای wfadmin رمز آزمایشی یکتا تعیین کنید. گواهی محلی خودامضا (اعتبار ۱۴ روز) را پس از بررسی فقط در مرورگر آزمایشی مورد اعتماد قرار دهید. نشانی https://localhost:5443 را باز کنید و با wfadmin وارد شوید. بررسی TLS را غیرفعال نکنید. نصب مجدد رمز موجود را حفظ می‌کند. مدیر مشاهده گزارش رخدادها و بازدیدکننده مشاهده اطلاعات را دارد؛ هیچ‌کدام اجازه تغییر فایروال یا کاربران ندارند. ورود root ممنوع است. برای دادن مجوز مشاهده به حساب محلی غیرسیستمی موجود داخل کانتینر: `docker exec wallforge-rc2 usermod -aG wallforge-viewer USERNAME`.

## عیب‌یابی و حذف
با `docker ps -a` وضعیت کانتینر و با `docker exec wallforge-rc2 ufw status numbered` وضعیت فایروال آزمایشی را بررسی کنید. دستور health بالا اتصال HTTPS را بررسی می‌کند. خطای 429: حداقل یک دقیقه صبر و دوباره تلاش کنید؛ محدودیت امنیتی را تغییر ندهید. خطای 401: رمز و گروه کاربر؛ خطای 403: سطح دسترسی یا HTTPS را بررسی کنید. توقف: `docker stop wallforge-rc2`. اجرای مجدد: `docker start wallforge-rc2` و سپس `docker exec -d wallforge-rc2 bash /opt/wallforge/start.sh`. حذف کامل محیط آزمایشی: `docker rm -f wallforge-rc2` (اطلاعات و کلیدهای داخل کانتینر حذف می‌شوند). گواهی آزمایشی را از فهرست اعتماد مرورگر حذف کنید. نیازی به تغییر فایروال میزبان نیست.

## نتیجه تست و محدودیت‌ها
[اجرای ۹۳ گیت‌هاب](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47364967856): هر شش مرحله موفق، شامل بررسی هش، نصب و نصب مجدد و تست خود بسته، سپس انتشار همان بسته. کامیت انتشار: 6b46926046d9c98bcd58143a34ce3597a2b98500. پوشش کامل کد، بررسی مستقل امنیتی، ترافیک خارجی IPv6، بوت و ریبوت واقعی systemd و ماندگاری journald تأیید نشده‌اند. گزارش رخدادهای پنل در حافظه است و با اجرای مجدد سرویس پاک می‌شود. مدیریت نوشتنی فایروال و کاربران و LDAP/AD وجود ندارد. این نسخه برای محیط عملیاتی نیست.

---

## آرشیو راهنمای ساخت از سورس (پیش از انتشار)

# نصب آزمایشی WallForge نسخه 0.1.0 روی اوبونتو

> این نسخه هنوز برای انتشار عمومی و استفاده روی سرور عملیاتی تایید نشده است. آزمایش‌های واقعی PAM و UFW را روی ماشین مجازی اوبونتو انجام دهید.

## پیش‌نیازها

اوبونتو، SDK نسخه 10 دات‌نت، Node.js نسخه 24، ابزارهای UFW و sudo و کتابخانه PAM. برای ساخت Helper بومی PAM به gcc و libpam0g-dev نیاز داریم.

## ساخت نرم‌افزار

```bash
git clone https://github.com/mehrdadbahrainy/wallforge.git
cd wallforge
git checkout feature/v0.1.0-foundation

dotnet publish src/WallForge.Api/WallForge.Api.csproj -c Release -o ./out/api
cd frontend
npm install
npm run build
cd ..
mkdir -p out/api/wwwroot
cp -a frontend/dist/wallforge/browser/. out/api/wwwroot/
```

## احراز هویت با حساب‌های اوبونتو

```bash
sudo groupadd --system --force wallforge-admin
sudo groupadd --system --force wallforge-viewer
sudo usermod -aG wallforge-admin YOUR_UBUNTU_USERNAME
sudo install -o root -g root -m 0644 ops/pam.d/wallforge /etc/pam.d/wallforge
```

ورود با PAM انجام می‌شود و نرم‌افزار پایگاه داده رمز عبور جداگانه ندارد. فقط کاربران محلی عضو یکی از دو گروه بالا اجازه ورود دارند. ورود root ممنوع است. در نسخه 0.1.0 حتی مدیر هم نمی‌تواند تنظیمات فایروال یا کاربران را تغییر دهد.

## مجوز محدود خواندن وضعیت UFW

```bash
sudo useradd --system --home-dir /var/lib/wallforge --shell /usr/sbin/nologin wallforge-api
sudo apt-get install -y gcc libpam0g-dev
gcc -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -o /tmp/wallforge-pam-auth src/WallForge.PamHelper/wallforge-pam-auth.c -lpam
sudo mkdir -p /usr/local/libexec
sudo install -o root -g root -m 0755 /tmp/wallforge-pam-auth /usr/local/libexec/wallforge-pam-auth
sudo install -o root -g root -m 0440 ops/sudoers.d/wallforge /etc/sudoers.d/wallforge
sudo visudo -cf /etc/sudoers.d/wallforge
```

مجوز sudo فقط دو فرمان مشخص را پوشش می‌دهد: Helper بومی احراز هویت PAM بدون آرگومان و فرمان ثابت و فقط‌خواندنی `ufw status numbered`. رمز عبور از طریق ورودی استاندارد به Helper ارسال می‌شود، نه آرگومان فرمان. از تغییر مجوزهای `/etc/shadow` یا دادن دسترسی نامحدود sudo به سرویس خودداری کنید.

## اجرای آزمایشی با HTTPS

```bash
ASPNETCORE_URLS=https://localhost:5443 dotnet out/api/WallForge.Api.dll
```

گواهی TLS باید روی سیستم مورد اعتماد باشد. ورود از طریق HTTP عادی کار نخواهد کرد، چون کوکی‌ها فقط در اتصال امن ارسال می‌شوند.

برای اجرای سرویس systemd، فایل `ops/systemd/wallforge-api.service` در مخزن وجود دارد. بعد از نصب در `/opt/wallforge/api`، یک reverse proxy دارای TLS در شبکه مدیریت راه‌اندازی کنید. برنامه نباید مستقیما در اینترنت عمومی باز باشد.

## تست‌های ضروری پیش از انتشار

- موفق و ناموفق بودن ورود از طریق PAM با حساب واقعی اوبونتو
- منع ورود root، کاربران قفل‌شده و حساب‌های خارج از گروه‌های مجاز
- تفکیک مدیر و بازدیدکننده و بررسی دسترسی Audit
- لغو فوری مجوز بعد از خروج کاربر از گروه‌های WallForge
- مشاهده دقیق UFW روی ماشین مجازی و اطمینان از نبود مسیر تغییر فایروال
- اجرای موفق Build، تست‌ها و ثبت نتیجه در فایل مدیریت پروژه

**محدودیت‌ها:** مدیریت قوانین و کاربران هنوز فقط‌خواندنی است. قابلیت Safe Apply در نسخه 0.2.0 اضافه خواهد شد. گزارش رخدادهای پنل در حافظه نگهداری می‌شود و بعد از راه‌اندازی مجدد پاک می‌شود. گزارش سیستمی در journal ثبت می‌شود. تغییر قفل حساب پس از ورود ممکن است تا پایان نشست کوتاه فعلی اثر نکند. این موضوع باید پیش از انتشار روی اوبونتو آزمایش شود.

## اصلاح امنیتی محدودیت زمان UFW

فرمان sudo فقط‌خواندنی جدید از timeout متعلق به root استفاده می‌کند: `/usr/bin/timeout --signal=TERM --kill-after=1s 6s /usr/sbin/ufw status numbered`. فایل sudoers و API را با هم به‌روز کنید و مجوز مستقیم قدیمی UFW را حذف کنید. هیچ wildcard یا فرمان timeout دلخواه مجاز نیست. تنظیمات جدید systemd شامل منع core dump، umask0077 و خروجی صریح journal است؛ پذیرش زمان اجرا و ماندگاری journal به آزمون VM واقعی نیاز دارد.
