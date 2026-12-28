# Experimental local 0.3.3 stabilization — unpublished, not installed

Baseline: corrected exact [#38 local 0.3.2](LOCAL_CANDIDATE_0.3.2.md), owner handoff completed. Preserve its immutable artifact and every active sample. Latest public stable remains [0.3.0](https://github.com/mehrdadbahrainy/wallforge/releases/tag/v0.3.0). No main merge, tag, public release, system upgrade or production qualification.

## Scope
- [#41 contention stabilization](PACKAGE_TRANSACTIONS_CANDIDATE.md#known-local-032-issue-and-next-stabilization): a Services-scoped, bounded, cancellable queue for only existing GET reads and exact known busy response, no mutation replay or stale eligibility; preserve visual design, role/CSRF, explicit consent and package/service controls.
- [Measured agent response allocation #17](AGENT_RESPONSE_ALLOCATION.md): exact #37 fix, pooled bounded cleared buffers and owned JSON after validation; unchanged GC, permissions, limits, authorization, independent recovery. #39 measured lower memory with comparable performance in same-VM bounded workload.
- No new package, service or account feature; [Epic #34](https://github.com/mehrdadbahrainy/wallforge/issues/34) and v0.4.0 roadmap preserved.

## Qualification
Use the exact new unpublished CI artifact only after verifying ZIP digest, archive SHA256SUMS, embedded VERSION=0.3.3 and SOURCE_COMMIT=exact synthetic source; any new installation requires separate coordination and a fresh disposable lab/VM, never overwrite accepted 0.3.2 or operational Platrix.

- Frontend actual Chromium known busy serialization, bounded exhaustion, unrelated errors, cancellation/navigation, selection/freshness, no automatic POST replay, both roles/fixed shell/mobile, existing package/authorization, resource and 180 lifecycle gates unchanged.
- API owned-buffer framing, malformed/large/cancelled, actual Unix socket semaphore and HTTP ownership, synthetic allocation/retention.
- Exact native independent comparison: accepted #38 exact 206caa99 (0.3.2) vs current source (0.3.3), three 5-warm/30-pair cold trials and 180-pair long soak, same strict original memory/latency thresholds, preserve all results and prior failed samples. No claim #17 closed.
- All previous actual native signed package/SSH/firewall recovery and candidate build/version/coverage/regression gates; real installed Windows #41 acceptance separately authorized if needed. No independent audit or production claim (#7/#11/#17 and hosted cgroup remain separate).
