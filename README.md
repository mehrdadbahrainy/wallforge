# WallForge

**Safe. Simple. Open.**

WallForge is an early-stage, open-source web application for **safe Ubuntu firewall, service and local Linux access management**.


> Current source: v0.3.0 Ubuntu service administration and UFW Safe Apply. Published versions are listed in [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest); verify release checksums and CI evidence before use.

## Install on Ubuntu 24.04 LTS x86_64

[Latest stable download](https://github.com/mehrdadbahrainy/wallforge/releases/latest) · [English guide](docs/INSTALL_v0.3.0.en.md) · [راهنمای فارسی](docs/INSTALL_v0.3.0.fa.md)

> [!WARNING]
> Not independently security audited. Use a recoverable Ubuntu host and trusted access only. The API listens on loopback HTTPS; never expose it directly on the Internet.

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

Service administration is admin-only. SSH and control-plane disruption is refused; nginx supports start/stop/restart and boot enable/disable, SSH start/enable only, and UFW engine state is controlled through Safe Apply. Other service units are inventory-only. Packages are restricted to ufw, openssh-server and nginx; no arbitrary commands, package removals or arbitrary sources. For historical planning see [roadmap](docs/ROADMAP.md); future milestones are not shipped capabilities.

## Unreleased local candidate capabilities (not in public v0.3.0)

The proposed local 0.3.1 development candidate separates installed systemd inventory from a dynamic, bounded, admin-only **local APT package catalogue** ([#19](https://github.com/mehrdadbahrainy/wallforge/issues/19)). Search/page package names, descriptions, installed and candidate versions and verified installed package file evidence; the read-only catalogue never updates repositories or installs packages. Existing selected native installation allowlist and Docker read-only boundary remain unchanged. See [catalogue help, prerequisites and limitations](docs/APT_CATALOGUE.md). Version/packager integration and acceptance are separate; the latest published release remains 0.3.0.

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

**نسخه پایه فقط‌خواندنی [0.1.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0) برای نصب بومی Ubuntu 24.04 منتشر شده است.** [راهنمای نصب فارسی](docs/INSTALL.fa.md) را بخوانید؛ این نسخه ممیزی مستقل امنیتی نشده و نباید مستقیما در اینترنت عمومی قرار گیرد.

- رابط کاربری: Angular و TypeScript
- API: ASP.NET Core
- احراز هویت: کاربران لینوکس از طریق PAM، بدون پایگاه داده رمز عبور مستقل
- مجوزها: گروه‌های `wallforge-admin` و `wallforge-viewer`
- اولین هدف: مشاهده وضعیت UFW و کاربران/گروه‌های محلی
- نسخه 0.2.0: تغییر امن قوانین فایروال با بازگشت خودکار در صورت تایید نشدن
- نسخه 0.3.0: مدیریت ایمن سرویس‌ها و بسته‌های منتخب، مشاهده لاگ و فعال/غیرفعال کردن UFW با بازگشت خودکار؛ وضعیت انتشار در [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest)
- قابلیت‌های مدیریت کاربران، کلیدهای SSH و دسترسی sudo در نسخه‌های بعدی

برای مشاهده امکانات دقیق هر نسخه، فایل [نقشه راه](docs/ROADMAP.md) را ببینید.


## Development and evidence

- [Current project brief](docs/PROJECT.md)
- [English installation](docs/INSTALL.en.md) and [Persian installation](docs/INSTALL.fa.md)
- [Security model and limits](docs/SECURITY.md), [HTTP API](docs/API.md), [Contributing](CONTRIBUTING.md)
- [Release notes](docs/RELEASE_NOTES_v0.1.0.md), [test report](docs/TEST_REPORT_v0.1.0.md), [CI status](docs/CI_STATUS_v0.1.0.md), [release checklist](docs/RELEASE_CHECKLIST_v0.1.0.md)
- [Roadmap](docs/ROADMAP.md) and [release reconciliation](docs/RELEASE_RECONCILIATION_2026-12-27.md)

[Docker lab read-only inventory (development candidate, #10)](docs/DOCKER_LAB_READONLY.md) documents the candidate-only compatibility scope. Historical RC1 and RC2 Docker laboratory guides are kept separately; use the stable native guide for new installations. Previous release assets and tags are unchanged.
