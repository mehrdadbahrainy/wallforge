# Reviewed APT package transactions — unpublished development candidate

Issues [#31](https://github.com/mehrdadbahrainy/wallforge/issues/31) and [#32](https://github.com/mehrdadbahrainy/wallforge/issues/32). This is next-version candidate source, not a feature of the published 0.3.0 archive or the accepted 0.3.1 local sample. Do not deploy it to a production machine until the separate qualification gates pass.

## Scope

- An administrator on native Ubuntu 24.04 x86_64 or the host-attested isolated writable Docker lab may request a plan to install a selected available package, or upgrade a single, selected, or explicitly **all eligible** installed packages.
- The upgradable list includes newer candidates and explicit blocked reasons; a package preliminarily eligible for preview may still be blocked by its combined dependency graph. “All eligible” is not an unattended system-wide upgrade: the plan shows exact selected names, dependencies, expected versions, origin labels, and excluded packages. More than 100 requested packages, 200 changed packages, or 200 exclusions results in an explicit blocked plan, not an automatic chain of batches.
- No raw commands, repositories, package file URLs, APT flags, arbitrary service commands, remove/purge, downgrade, reinstall, held-package change, repair, auto-removal, cache purge or repository refresh are exposed by the new transaction interface. Those are separate future features requiring separate safety design. The existing read-only catalogue is search/discovery only; legacy selected package endpoints remain argument-exact for compatibility. New UI install actions use the reviewed transaction.
- Protected platform, essential/important/required, kernel, APT/dpkg, SSH, firewall/network, authentication, runtime, management and other critical package families are blocked even when a transitive dependency requests them. A protected common management reverse proxy must be handled through local maintenance. Nginx additionally checks for references to protected management ports in its existing configuration.

## Safety and execution

A root-owned fixed Unix socket protocol independently checks the local administrator; privileged access remains denied in restricted/read-only Docker and for viewers. Preview and confirm are authenticated admin + CSRF. Exact package names only. Candidate versions, architecture, expected SHA-256 and trusted origin information are obtained from configured authenticated APT indexes, never accepted from browser input. Insecure trust overrides and nonstandard APT state/source/executable paths are refused. Config/source/keyring/index/status evidence is fingerprinted. APT indexes are not refreshed as part of this action; index metadata can be stale and an observed timestamp is not a last successful refresh time.

The bounded preview runs in a separate process (not the long-lived agent) with the python-apt resolver and no shell. A successful plan is actor-bound, expires after 120 seconds, and includes the exact reviewed resolved dependency change graph and exclusions. Metadata, dpkg state, held status, candidate content digests and the resolved graph are revalidated in a fixed root-owned systemd job under the APT frontend/system and index locks; precisely the revalidated in-memory marked APT cache is committed. Plan expiry is checked again after lock acquisition and before commit; a competing external APT lock cannot be bypassed. APT verifies authenticated downloads; the package manager only executes its normal configured signed repository/package behavior, never a request-supplied command or URL.

Queue/worker state is durable and root-owned. The package lock serializes with the pre-existing selected package worker; a queued or running package transaction blocks new firewall and service mutations. An existing unconfirmed firewall change blocks package confirmation. The state lock is held only during reservation/start/final state/audit, not while APT fetches or commits; the independent firewall rollback timer remains separate. No automatic retry of interrupted jobs. Actor and account authorization is rechecked before worker execution.

**No universal package rollback.** Package maintainer scripts may change configuration, start/restart/stop services or require reboot. Where dpkg offers an existing conffile choice, the existing file is retained; this does not guarantee scripts cannot alter configuration. Review planned changes and exposure, keep out-of-band access, test maintenance windows, and take independent backups/snapshots. On failure/interruption inspect package job state, observed versions and the local APT/dpkg journal/status; partial changes may remain. A broken or unfinished dpkg state is refused by future plans until restored through explicitly authorized local maintenance. Never interpret “failed” as “unchanged” or “interrupted” as “rolled back”.

## HTTP contract

| Route | Authorization | Purpose |
|---|---|---|
| GET /api/host/packages/upgradable?q=&limit=20&offset=0 | admin, write-capable environment | bounded eligible/blocked installed update list, observed UTC timestamp and pagination |
| POST /api/host/packages/plan | admin + CSRF | {operation: install or upgrade, selection: selected or all, packages: exact name array} |
| POST /api/host/packages/confirm | admin + CSRF | {planId}; explicit consent only after valid preview, returns queued job ID |
| GET /api/host/packages/job?jobId=... | admin, actor-bound | queued/running/succeeded/failed/interrupted, exact reviewed changes and observed version verification if available; omit ID for actor's latest job or none |

Plan returns plan ID, UTC expiry, exact requested list, changed versions (installed/candidate), trusted origin labels, requested/dependency flag, explicitly blocked entries, download/disk estimate, restart warning and canConfirm. Disk delta can be negative. A blocked/no-op plan has null ID/expiry and cannot confirm. No raw apt/dpkg errors or credential-bearing URLs are returned. The local root journal may contain sensitive system output and should not be shared blindly.

## Validation gates

Separate deterministic unit tests, real signed repository engine tests inside a disposable Ubuntu container (not host), authenticated transaction/job tests in a native Ubuntu VM and an attested disposable Docker laboratory, actual browser role/preview/confirmation/error/job state checks, and existing firewall/service/recovery/performance regression gates. Include exact selected and all eligible updates, real held/protected packages unchanged, package conflict/removal denial, stale metadata refusal, maintainer-script error and interrupted worker (no fake rollback), local test fixture cleanup, and test that host/other containers are unaffected. Hosted Linux Docker systemd/cgroup restrictions and bare-metal/production qualification remain separate. No independent audit claim.
