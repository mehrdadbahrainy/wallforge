# Historical accepted local 0.3.2 candidate — unpublished

The previous local 0.3.1 [#28 candidate](https://github.com/mehrdadbahrainy/wallforge/pull/28) was accepted by the owner after actual isolated Windows Docker testing. It remains unchanged. Latest public stable is [0.3.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.0). This candidate is not a tag, release, upgrade recommendation or production qualification.

## Scope
- Preserve the owner-approved [UI design system](UI_DESIGN_SYSTEM.md), fixed shell, installed service filtering/sorting, dynamic APT catalogue, existing guarded service and firewall operations in supported modes.
- [Package transactions](PACKAGE_TRANSACTIONS_CANDIDATE.md): installed updates, per-item/selected/all-eligible preview, exact dependency changes, trusted source/version and size/risk, explicit consent, job result verification and blocked/excluded reasons. Signed configured sources only; no arbitrary commands, removal, unbounded upgrade, automatic repair/rollback.
- Preserve fixed named initial install for absent UFW/OpenSSH only under hardened signed new-only dependency policy; no protected upgrade bypass. General catalogue uses reviewed plans. Existing service action allowlist and default read-only mode unchanged.
- The full module roadmap remains [Epic #34](https://github.com/mehrdadbahrainy/wallforge/issues/34); v0.4.0 user/group management is not part of this candidate.

## Candidate installation and provenance
Use the exact unpublished CI artifact from the candidate PR only, verify ZIP digest, `SHA256SUMS.txt` internal archive digest, `VERSION.txt` (0.3.2), `SOURCE_COMMIT.txt` (exact synthetic PR source), and installer assets. Do not overwrite any existing instance.

For disposable local Docker use the exact bundled launcher and a free loopback port per [writable lab guide](DOCKER_LAB_WRITABLE.md), keeping host peers/mounts/network namespace isolated. Fresh host-attested lab only. For native, use a fresh disposable Ubuntu 24.04 x86_64 VM and the exact `install-ubuntu.sh`; never test on the operational Platrix host. Verify pinned local TLS health version/channel and actual admin/viewer roles.

## Regression #40 and acceptance evidence

The first exact integrated artifact e9b8d44 passed actual native package-worker/full native and fresh Windows baseline firewall/service operations, and the fixed OpenSSH install completed its verified signed graph (8 new packages, exact observed versions). However socket-only startup after OpenSSH installation/restart left `/run/sshd` absent; real UFW rule preview failed closed. [#40](https://github.com/mehrdadbahrainy/wallforge/issues/40) requires a source correction and fresh exact artifact, not a bypass. The corrected candidate securely provisions the fixed runtime directory without following links; the actual configured and listening SSH ports remain protected. The previous artifact is diagnostic, not ready for handoff. Browser fixture and persistent journal completion corrections are test-only; the SSH runtime fix is a product-source change.

## Exact qualification required
- Reproducible source/version/archive checks, build/type/unit/coverage and actual Chromium both roles/mobile/keyboard, consent/expiry/conflict/blocked/failed/observed-status and polling lifecycle. Keep all existing strict memory/performance assertions.
- Real signed source install and dependency graph, selected and all eligible updates; protected/held unchanged; stale, external APT lock and unsafe graph refusal, worker interruption and partial maintainer-script error (never claim rollback). Exact installed API, role/CSRF, audit/job and actual package/service state.
- Existing native and disposable Docker UFW CRUD/timer/restart/boot recovery, service lifecycle/logs and browser acceptance; actual Windows fresh install independently; hosted Linux cgroup limitations remain separate.
- Independent security audit #7, representative operational qualification #11 and intermittent native memory gate #17 remain unresolved unless separately evidenced. Do not publish or deploy to production solely because a local lab operates.

Exact current results are recorded in the associated candidate PR and project evidence; this checklist is not a claim that every gate passed.

## Final exact acceptance record

Corrected [#38](https://github.com/mehrdadbahrainy/wallforge/pull/38#issuecomment-8128106207) exact 206caa99 / synthetic beab508f: 20/22 CI passed (two hosted Linux cgroup prerequisites failed), full native and fresh Windows installed Chrome real packages/SSH/firewall accepted. #41 transient read-only 409 recovered with explicit job/local results refresh. Previous diagnostic e9 artifact not accepted. This locally accepted artifact remains unchanged; next experimental [0.3.3](LOCAL_CANDIDATE_0.3.3.md) is not deployed/released.
