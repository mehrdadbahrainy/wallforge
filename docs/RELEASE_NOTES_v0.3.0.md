# WallForge v0.3.0 — Ubuntu service administration

- Inspect installed systemd service units and boot/runtime state independently.
- Inspect selected APT package versions/candidates; install ufw, OpenSSH and nginx with an explicit confirmation, using the host's configured APT repositories.
- View bounded recent journal entries for the selected services; run permitted nginx lifecycle/boot actions and SSH start/enable.
- Enable/disable the UFW engine using the existing durable Safe Apply workflow, with preview, explicit confirmation and rollback.
- Existing IPv4/IPv6 rule CRUD, PAM authorization, least privilege and resource gates retained.

Ubuntu 24.04 x86_64 native systemd only. This is not a general root console or package manager. Service controls are deliberately allowlisted; SSH stop/restart/disable, control-plane service modifications, arbitrary packages and removals are refused. Package installation is asynchronous and may start listeners or dependencies; no automatic package rollback. Journal can still contain sensitive material. Only authorized admins view/control services. Independent security review remains outstanding; keep out-of-band access and never expose the panel directly to the Internet.

راهنمای فارسی و انگلیسی همراه بسته و در مخزن موجود است. وضعیت انتشار و نتیجه دقیق CI در همین صفحه و فایل CI-GATES.json ثبت می‌شود.
