# WallForge 0.3.1 local candidate — exact acceptance record

**Status: local evaluation accepted; full release/production qualification is incomplete.** This evidence documents the installed, unpublished candidate [draft PR #28](https://github.com/mehrdadbahrainy/wallforge/pull/28), exact code head `bd338cd7b8fa7bb4f73a5353f2374e786792f307`. This **documentation-only overlay** does not change the installed package, its source SHA, prior instances, the public v0.3.0 tag/assets, or main. It does not publish v0.3.1. Historical release documentation remains unchanged.

## Verified exact package provenance

| Field | Verified value |
|---|---|
| Code head | bd338cd7b8fa7bb4f73a5353f2374e786792f307 |
| Code tree | 81d068fea014642e587db8330e1beed482692594 |
| Synthetic PR archive SOURCE_COMMIT.txt | 0db9954851ac3147c74375e8c9dd21358e3fd67d |
| VERSION.txt / health version / channel | 0.3.1 / 0.3.1 / local-candidate |
| Package run | [52142602834](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52142602834) |
| Unpublished artifact | 17988553271, wallforge-candidate-unpublished |
| Artifact ZIP SHA-256 | 39ffa4ec2fca6812297b14cbd0cea57a00f84755c03585e5d015fbab879f30ee |
| Inner archive | wallforge-v0.3.1-linux-x64.tar.gz |
| Inner SHA-256 | e81be0353a5e168f124338070fb72059badf3f55e88ab87bf6580a1e9bfb07a7 |

Both hashes were independently checked against the exact artifact and its internal SHA256SUMS.txt; version/source and actual packaged writable acceptance script were verified. The test-only final head adds bounded 20s post-restart recovery settlement while retaining all restore/journal/exact-baseline checks. CI artifact retention may expire; do not treat it as a stable release download. A docs-only follow-up commit is not the installed code SHA.

## Actual fresh local Windows Docker acceptance — PASS

A separate disposable loopback-only Ubuntu Docker lab on 5943 was created with the official packaged host-attested writable launcher and exact archive. Prior containers and host settings were not changed. Actual installed HTTPS health and pinned TLS, local PAM administrator, viewer denial, private systemd/network/cgroup prerequisites and Docker inspection passed. Tests exercised:

- Real local package catalogue data, read-only listing, existing selected allowlist, denial for unsupported installs and role boundaries. Signed selected nginx APT installation, actual start/stop/restart, boot enable/disable, bounded journal.
- Live UFW IPv4 and IPv6 create/replace/numbered delete against kernel rules and exact rule-file baseline; protected management and CSRF checks; explicit rollback, independent timer with API and agent stopped, actual Docker restart with pre-UFW restore and final verification.
- Actual installed Chrome: combined unit-name/runtime/load/boot filter, observable ascending/descending multi-row sort and reset, catalogue search/pagination and support/unknown state distinction, fixed shell scroll, real firewall/service actions and audit.
- Restored initial lab UFW inactive management-only baseline, no pending change, nginx inactive/disabled; removed temporary fixture accounts. Existing local test instances, including 5743 and 5843, were untouched. The product owner received the local candidate for testing; personal post-handoff opinion is not asserted.

This is actual isolated Windows Docker acceptance of the exact candidate, not evidence that a production host or bare metal is safe.

## Exact automated and native evidence

Final exact #28 CI: **18/20 jobs green; 5/6 workflows successful**.

- Standard CI, API and Angular/unit/integration, combined API coverage, actual Chromium regression and visual artefact, Ubuntu reboot/UFW persistence, network/audit, Safe Apply regression all passed. Fresh local build 0 warning/errors backend, 26 agent tests, 32 frontend tests, four actual Chromium suites including 24 visual captures; unchanged 260 kB soft warning (initial 266.96 kB raw /70.52 kB estimated wire). Full local API smoke was constrained by cloud Unix-socket permissions; exact CI API job passed.
- Exact [Chromium lifecycle memory](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52142602837), artifact 17988389486: 180 measured cycles, +392,204 retained JS bytes post warmup, stable 247 DOM nodes / 3 documents / 20 listeners / 0 intervals, p95 651.50 ms under unchanged 1500 ms gate. No leak-free assertion.
- Exact [native Ubuntu VM](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52142602834/job/161235281959), evidence artifact 17989447217 (SHA256 7774c07b21ab80330cda50ace5ab14950b6273cc5387707afca1456784fcd98c, validated exact inner archive): native installed production Chromium/PAM login, preview/apply/pending recovery/rollback, systemd services/package/journal, true APT install/lifecycle, UFW and timer passed. Repeated service inventory/journal 30 samples: API process-private +14,832 KiB, agent +48 KiB, combined p95 962.24 ms. Separate actual dynamic catalogue APT/dpkg/ownership/pagination/role/no write passed; six reads +1,064 KiB API, agent unchanged, p95 1480.51 ms. Prior product-identical exact head 7daa5da2 also passed native with service +15,468 KiB and catalogue +1,112 KiB. Existing [#17](https://github.com/mehrdadbahrainy/wallforge/issues/17) intermittent earlier native over-budget observations remain unresolved; both passing runs are evidence, not closure.
- Ordinary hosted Docker actual installed Chromium local catalogue data passed without systemd. The [strict read-only systemd lab](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52142602834/job/161235282010) and [strict writable systemd lab](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52142602834/job/161235281923) failed **before application startup**: private `/sys/fs/cgroup` read-write remount was write-protected by the hosted runner. No isolation weakening, bypass or threshold relaxation.

## Known qualification gaps

- Independent security audit [#7](https://github.com/mehrdadbahrainy/wallforge/issues/7), representative pre-production acceptance [#11](https://github.com/mehrdadbahrainy/wallforge/issues/11), native memory intermittency [#17](https://github.com/mehrdadbahrainy/wallforge/issues/17) and exact hosted systemd Docker runner qualification remain open. No bare-metal production acceptance.
- [#25](https://github.com/mehrdadbahrainy/wallforge/issues/25) exact prior native apt-cache concurrency failure preserved. Scoped fix and deterministic error-state tests plus successful actual native and Windows install acceptance are included; do not infer broad production concurrency reliability or close the issue from passing local evidence alone.
- Initial standalone #22 local browser workflow latency exceeded gate (2090/1737 ms; exact #18 same-cloud baseline 1608 ms); independent CI latest standalone and integrated pass. Recorded separately, not erased. The 260 kB soft budget remains unchanged and is a warning; safety-critical controls stay eager.
- Public stable remains **v0.3.0**. No release/tag/main merge, no installation on a production host, no unrestricted package/service operations.

For local test guidance see [0.3.1 candidate guide](LOCAL_CANDIDATE_0.3.1.md), [filters](SERVICE_INVENTORY_FILTERS.md), [catalogue](APT_CATALOGUE.md), [writable lab](DOCKER_LAB_WRITABLE.md), and [design system](UI_DESIGN_SYSTEM.md).
