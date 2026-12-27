# WallForge

**Safe. Simple. Open.**

WallForge is an early-stage, open-source web application for **safe Ubuntu firewall and local Linux access management**.


> v0.2.0 source adds Safe Apply. See [v0.2.0 English guide](docs/INSTALL_v0.2.0.en.md), [راهنمای فارسی](docs/INSTALL_v0.2.0.fa.md), and [verification/security boundaries](docs/V0.2.0_VALIDATION.md). The latest **published** version remains the one listed in [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest); v0.2.0 requires the exact-main CI and native package gates.

## v0.1.0 stable read-only foundation

[Download native Ubuntu installer](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.1.0) · [English guide](docs/INSTALL.en.md) · [راهنمای فارسی](docs/INSTALL.fa.md) · [Verified CI](https://github.com/mehrdadbahrainy/wallforge/actions/runs/47576547655)

Stable read-only foundation, Ubuntu 24.04 LTS x86_64 with systemd. Verify SHA256 before installation. No .NET SDK or Node.js required.

> [!WARNING]
> The release is not independently security audited; use a recoverable Ubuntu host and trusted access only. The API listens on loopback HTTPS; never expose it directly on the Internet. Firewall and user modification are not available in v0.1.0.

## Architecture

- **Frontend:** Angular + TypeScript
- **API:** ASP.NET Core (unprivileged service)
- **Host read boundary (v0.1):** unprivileged API invokes two fixed, argument-exact root operations: a tiny native PAM verifier and read-only `sudo -n /usr/bin/timeout --signal=TERM --kill-after=1s 6s /usr/sbin/ufw status numbered`; v0.2 adds a separate root-owned constrained mutation agent and independent host recovery.
- **Firewall:** UFW initially; nftables backend planned after v1.0
- **Authentication:** Linux PAM, with independent authorization via `wallforge-admin` and `wallforge-viewer` OS groups
- **Deployment:** single Ubuntu host at first, trusted HTTPS management network only

Local Linux accounts authenticate to WallForge through PAM; there is **no second password database**. PAM login does not by itself confer WallForge access. Root login is disabled by default, access is denied unless explicitly authorized, and privileges must be checked again for sensitive requests.

## Released and planned versions

| Version | Goal | Highlights |
| --- | --- | --- |
| 0.1.0 (released) | Secure read-only foundation | PAM login, OS-group roles, UFW visibility, local users/groups inventory, Angular UI, audit/CI |
| 0.2.0 | Safe firewall editing | UFW rules, preflight checks, timed rollback, confirmation, IPv4/IPv6 |
| 0.3.0 | User and group administration | Create/lock/unlock users, group membership, protected-account safeguards |
| 0.4.0 | SSH and sudo access | Authorized SSH keys, controlled sudo access, safety validation |
| 0.5.0 | Security visibility | Docker published-port visibility, effective network exposure warnings, audit filtering |
| 0.6.0 | Deployment and operations | Ubuntu packaging, systemd integration, backup/restore, upgrade tests |
| 1.0.0 | Stable single-host release | Security review, recovery drills, hardening, complete tested docs |
| 1.1.0 | Firewall backend expansion | nftables backend after parity/security review |
| 1.2.0 | Multi-host operations | Authenticated agent connectivity, per-host policies and health |

The release list is authoritative for publication; v0.2.0 Safe Apply requires exact-main acceptance before stable publication. Actual release provenance and completed gate links are attached to the GitHub release. Later versions are **targets, not shipped features**. The complete acceptance criteria and order of work are in [ROADMAP.md](docs/ROADMAP.md).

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
- نسخه 0.2.0: تغییر امن قوانین فایروال با بازگشت خودکار در صورت تایید نشدن؛ وضعیت انتشار را در [GitHub Releases](https://github.com/mehrdadbahrainy/wallforge/releases/latest) ببینید
- قابلیت‌های مدیریت کاربران، کلیدهای SSH و دسترسی sudo در نسخه‌های بعدی

برای مشاهده امکانات دقیق هر نسخه، فایل [نقشه راه](docs/ROADMAP.md) را ببینید.


## Development and evidence

- [Current project brief](docs/PROJECT.md)
- [English installation](docs/INSTALL.en.md) and [Persian installation](docs/INSTALL.fa.md)
- [Security model and limits](docs/SECURITY.md), [HTTP API](docs/API.md), [Contributing](CONTRIBUTING.md)
- [Release notes](docs/RELEASE_NOTES_v0.1.0.md), [test report](docs/TEST_REPORT_v0.1.0.md), [CI status](docs/CI_STATUS_v0.1.0.md), [release checklist](docs/RELEASE_CHECKLIST_v0.1.0.md)
- [Roadmap](docs/ROADMAP.md) and [release reconciliation](docs/RELEASE_RECONCILIATION_2026-12-27.md)

Historical RC1 and RC2 Docker laboratory guides are kept separately; use the stable native guide for new installations. Previous release assets and tags are unchanged.
