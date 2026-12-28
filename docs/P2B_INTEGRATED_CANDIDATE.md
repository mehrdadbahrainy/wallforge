# Exact 0.3.10 P2B integration candidate — native/strict/coverage qualified, Windows pending

**Unpublished exact hosted qualification completed; not installed on Windows, not a release or production-ready.** This draft
combines three exact preexisting review branches in a separate cloud checkout:

- #87 0.3.9 P2A/session candidate: original `783235635ddb453d732d28019966ffede154d966` strict native comparator was genuine 0/3 red (+17,060 / +16,912 / +16,888 KiB private growth vs strict <16,384 KiB). It was superseded by `13fc8baf79ca2c588c0fd45638343cb9db02c395`, incorporating measured bound-role correction #85 `2535809ed0f3772b066ddee8b2a455031725c279`. Its native/idle/strict passed but coverage catch remained red. Exact #87 successor `fd8affe645b6506efce0133e8db62ac5e112ab9d` passed strict native 3/3 and coverage; actual functional native P2A/warning/Continue passed but genuine pending expiry gate timed out awaiting exclusive CDP /auth/me 401 event, so the exact full gate did not pass. This draft now incorporates exact reviewed test-only successor `7e7b8a0a5e967ae085a6ab8e46c255eac9b1235d` (tree `41e463ab6e728e533ab2dc3bf994c66670a673ee`): actual browser-monotonic visible sign-in timing, independent CA-pinned read-only old-cookie401, exact one POST and pending/timer byte proof. No product timeout, sample, GC, strict threshold, native or coverage gate is relaxed. Full exact 7e7 native/strict/coverage qualification subsequently passed before the combined 0.3.10 acceptance (see #87 and its separate documentation draft #101).
- #88 UI-only P2B: `412c283992ee6c6b21b32f48178821c058db14e3`, immutable
  merge base f5eef4dc, exact cloud UI standalone 70/70, 16/16 synthetic
  Chromium and 112/112 authored AppComponent ranges, 299,966 initial bytes
  against unchanged 300 kB gate.
- #83 P2B backend: `b70c174828d26d69be3753064387ea93bded2051`, merge base
  `84ef49e9bd3fdd67c7e343129833899ef4527da4`. Its independently qualified
  native scope and reviewed live-only FORWARD guards do not substitute for
  actual exact combined acceptance.

Separate version 0.3.10 metadata is unpublished; exact native/strict/coverage qualification is complete. It does
not replace #87, downgrade any current installation, modify the owner's
offline Windows PC, main, stable assets/tags or any production environment.

## Product scope

[Exact UFW contract](UFW_CAPABILITIES.md) · [UI contract](UFW_P2B_UI.md) ·
[Session scope](SESSION_IDLE_CANDIDATE.md). P2B only: explicit routed FORWARD
IPv4/IPv6 rules with two distinct existing eligible forwarding-enabled links,
both numeric bounded management-safe TCP/UDP port selectors, explicit
non-overlapping source/destination networks, authoritative ifindices and
ordered exact route binding and stock-policy digest. UI is capability-gated,
modal and fail-closed; disabled and opaque records preserve lifecycle rules.
Root agent retains reviewed stock reload checks including actual live sysctls,
before/after framework, policy and ordered owned FORWARD chain exact
preimages, direct live-only drift protection for legacy host/toggle
transactions, durable-only recovery and journal retention on unsafe state,
and post-restore verification before clearance. No application write of
forwarding, sysctl, route/table, default policy, interface, bridge or NAT.
P3/global forwarding/routing/NAT and later framework protocols remain
separate roadmap items, not exposed by this candidate.

Session registry remains server-authoritative 20-minute idle / 8-hour
absolute; role/PAM checks/revocation, identity-bound CSRF/expected instance,
no background renewal, no mutation replay and independent Safe Apply timer
retained. Real native tests explicitly verify old cookies are rejected after
API process restart, then perform a fresh genuine PAM sign-in. No client
change grants authority.

## Mandatory exact combined qualification

All original P0/P1/P2A, signed packages, role/PAM/CSRF, SSH, UFW,
native independent rollback/reboot, strict independent resource comparison,
true unshortened 20-minute idle browser + pending-change rollback test,
initial 300 kB error budget, authored coverage, and other existing CI gates
remain mandatory and unchanged. The native job accommodates P2B fixture
duration; it does not extend any product timer, threshold or request budget.

The **installed native P2B browser gate is mandatory inside the actual
backend native P2B peer fixture**, not a synthetic substitute. The disposable
backend test alone creates/restores the two existing dual-stack test peer
links and enables/restores fixture forwarding and stock live values. At
verified stock prerequisites, its root-only atomic ready/done barrier
briefly pauses backend mutation. The CI runner creates a private source-
restricted relay limited to the exact disposable guest and loopback runner,
logs in with a separate generated PAM account, uses actual installed UI to
preview/apply/explicitly roll back IPv4 and IPv6 routed rules, proves exact
ordered pair, family, source/destination ports/networks, ifindices and
policy digest, actual user-forward kernel rules, TCP/UDP peer transit and
adjacent-source/destination negatives (live listeners separately proven),
and exact recovered durable bytes, rule inventory, global/per-link
forwarding and default routes. Before signaling the backend fixture, the
runner removes only its own temporary relay rule and verifies the exact
pre-relay UFW file hashes. If browser failure leaves pending state, wait
for independent watchdog, refuse relay removal if journal remains, and
fail the gate. The fixture verifies baseline/stock state, continues its
full existing independent routed packet/kernel/rollback/boot tests and
tears down its own test topology. No native browser mutation replay or
product topology provisioning. Existing P0/P1/P2A and true 20-minute
session installed browser tests still run after reboot; no test replaced.

Exact native actual combined results, strict resource gate including the verified
0.3.9 corrective successor and scoped independent review are complete. Fresh eligible Windows
acceptance after reconnect remains mandatory. No production guarantee.
Historical qualified 0.3.8 evidence and separate 0.3.9 investigation stay
unchanged. #7/#11/#17 remain open.

### Cloud preparation evidence (not native acceptance)

- Exact #83 root agent, latest #87 Identity/LocalAccounts/session registry and
  role filter, corrected #87 SmokeTests and #88 route rule view blobs matched
  their immutable source commits. Version check: provisional 0.3.10.
- 83/83 actual Python agent unit tests, 70/70 frontend component, TypeScript
  typecheck, 112/112 authored AppComponent V8, locked production build
  299,968 initial bytes (290,721 JS + 9,247 CSS; 299.97 kB / unchanged
  300 kB hard error gate). Actual Chrome for Testing 145 built-frontend
  synthetic suite 16/16 passed. Frontend runtime files and root agent were
  unchanged by the subsequent exact #87 13fc correction and fixture-only
  native browser wiring. No actual native route or Windows qualification
  is inferred from these local synthetic results.
- Exact API Release build after 13fc correction: zero warnings/errors.
  Full cloud smoke completed 518 PASS assertions (including role parity,
  lease/revocation and PAM descriptors) then stopped at AF_UNIX socket
  creation with platform Permission denied (13), the same cloud restriction
  already observed on the prior candidate. Do NOT count as full smoke pass.
  Separate existing agent-response-only gate passed its ownership, synthetic
  allocation-volume and retained-managed checks; these are not native RSS.
- All workflow YAML parsed and exact native run shell passed bash syntax;
  Python backend native test and JS installed P2B test syntax passed. The
  actual native installed gate and peer packet/rollback/boot/strict resource
  comparisons had NOT run at the time of this earlier cloud preparation.

No app topology changes or policy relaxation, no installed candidate, no
production deployment. The exact independently qualified #87 successor is included, and exact combined hosted acceptance has now passed. A separate owner-approved fresh Windows acceptance remains outstanding.


## Exact hosted qualification — 2026-12-28 UTC

**Status:** exact #92 native, strict and coverage passed. Windows PC offline; 0.3.8 remains sole active local lab. No install or replacement, migration, main/public release, production or independent full audit claim.

- [Exact draft #92](https://github.com/mehrdadbahrainy/wallforge/pull/92), head `bcfbe869455992072058f135c3c1eaf623ea740c`, tree `2ec8bfef7877245eddeb3e9dbb4162dfa996f8a2`; hosted artifact SOURCE synthetic `276cf09eee80222ea9380d259669c101da09b9a6` merges exact head into unchanged main `2f5a1720da3324ed9cafbae557238a77975b9a53`. Critical agent, native runner, route-browser and idle-browser source blobs matched head/synthetic; packaged agent/native runner matched exact source blobs. Embedded VERSION 0.3.10.
- [Candidate artifact 18018770503](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716454/artifacts/18018770503), ZIP SHA-256 `c8d71befe279622ee0914160b3058e407d7e2e9892fcef2f9a9706a9328fd562`, inner archive SHA-256 `d76e686f1c003fbfdd64f74d9e30c07d966b035b7f9e1ca4bc442d465efbdc63`. [Native evidence 18019657864](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716454/artifacts/18019657864), ZIP SHA-256 `b0ffe4ddc30b93744c16715826676ae6946f52bc24bb35086547e1a5090a0fc2`; downloaded ZIPs matched, native validated inner digest matched candidate. Ordinary browser, P2B browser and true idle firewall pre/post snapshot files byte-identical.
- [Native job 161470150225](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716454/job/161470150225) passed mandatory installed P2B browser inside live routed backend fixture: actual IPv4/IPv6 TCP/UDP peer transit and adjacent negatives; exact ordered pair, bindings and kernel user-forward tuple; explicit rollback, unchanged preimage/topology, exact relay baseline restored, no confirmation or replay. Backend actual wrong-link/positive and adjacent negatives, allow/deny/reject replacement, non-tail order, dual rollback/discard and no host default-route change. Stock live sysctl/policy/hook prerequisites and live-only FORWARD/drift refusal without unauthorized writes; durable journal retained on unsafe drift and exact recovery when requalified. Independent timer with API/agent stopped and reboot restored exact mixed disabled state, SSH remained reachable. Existing P0/P1/P2A actual packets/browser and signed package/service/role/PAM/CSRF gates passed. True unshortened 20-minute warning/Continue and separate automatic secure sign-in after original deadline, independent pinned authoritative old-cookie401, exact pending independent recovery/no confirmation or replay passed. App CDP response observations in that run were all 200; independent authoritative old-cookie401 and actual browser-visible deadline proof remained decisive, not a required missed CDP event.
- [Strict candidate job](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716450/job/161469725808) 3/3 independent API +15,692/+15,200/+15,684 KiB, agent +36/+44/+32, p95 1847/1878/1801ms; unchanged private limit <16,384 KiB, p95 <8,000ms. Separate instrumented diagnostic +17,504 KiB (false). Same-run [historical baseline](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716450/job/161469725406) strict 3/3 +15,624/+15,900/+14,804 KiB, p95 905/866/838ms, instrumented +16,112 pass. Diagnostic is not strict gate; no leak-free or long-soak claim, relative latency measured but absolute strict retained.
- Installed native 30 service/journal samples API +15,236 KiB, agent +28, p95 1,050.62ms; 1,050 reads and seven real preview/apply/rollback workflows, private dirty API +7,548 KiB and agent +436, firewall p95 64.60ms, all other routes ≤11.60ms. Native catalogue six reads p95 1,594.11ms, API +2,252 KiB, agent unchanged. Real signed package and SSH/UFW protections passed.
- [Coverage](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716415) five jobs green, combined authored API source 961/961 and branches 100%, 83 agent tests, 70 component tests and initial 299.97 kB under unchanged 300 kB. Eight exact workflow runs totaling **22/24 jobs green**, including ordinary CI, signed APT, safety, reboot and readiness. Only [validate 161470150222](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716454/job/161470150222) and [writable-docker 161470150179](https://github.com/mehrdadbahrainy/wallforge/actions/runs/52215716454/job/161470150179) failed at hosted private cgroup remount startup before systemd/WallForge; ordinary Docker APT/browser in validate passed before that. These are actual hosted prerequisites, not waived Windows lab acceptance. No threshold/test relaxation.

Next only after reconnect: separate fresh isolated exact Windows artifact acceptance (actual P2B peer topology and packet/browser/recovery plus prior session/role/services/package, no downgrade). Keep existing 0.3.8 until verified replacement; retire only authorized superseded exclusive lab resources afterward. #7 full independent security audit, #11 production staging/backup/recovery and #17 longer resource soak remain open. P2C/A1/A2/D1/O1 and P3 router/NAT remain separate, not included or qualified by this artifact.
