# Provisional 0.3.10 P2B integration candidate — qualification only

**NOT a qualified release, not installed, not production-ready.** This draft
combines three exact preexisting review branches in a separate cloud checkout:

- #87 0.3.9 P2A/session candidate: original `783235635ddb453d732d28019966ffede154d966` strict native comparator was genuine 0/3 red (+17,060 / +16,912 / +16,888 KiB private growth vs strict <16,384 KiB). It was superseded by `13fc8baf79ca2c588c0fd45638343cb9db02c395`, incorporating measured bound-role correction #85 `2535809ed0f3772b066ddee8b2a455031725c279`. Its native/idle/strict passed but coverage catch remained red. Exact #87 successor `fd8affe645b6506efce0133e8db62ac5e112ab9d` passed strict native 3/3 and coverage; actual functional native P2A/warning/Continue passed but genuine pending expiry gate timed out awaiting exclusive CDP /auth/me 401 event, so the exact full gate did not pass. This draft now incorporates exact reviewed test-only successor `7e7b8a0a5e967ae085a6ab8e46c255eac9b1235d` (tree `41e463ab6e728e533ab2dc3bf994c66670a673ee`): actual browser-monotonic visible sign-in timing, independent CA-pinned read-only old-cookie401, exact one POST and pending/timer byte proof. No product timeout, sample, GC, strict threshold, native or coverage gate is relaxed. Full 7e7 native/strict qualification remains ongoing and must complete before combined 0.3.10 native qualification.
- #88 UI-only P2B: `412c283992ee6c6b21b32f48178821c058db14e3`, immutable
  merge base f5eef4dc, exact cloud UI standalone 70/70, 16/16 synthetic
  Chromium and 112/112 authored AppComponent ranges, 299,966 initial bytes
  against unchanged 300 kB gate.
- #83 P2B backend: `b70c174828d26d69be3753064387ea93bded2051`, merge base
  `84ef49e9bd3fdd67c7e343129833899ef4527da4`. Its independently qualified
  native scope and reviewed live-only FORWARD guards do not substitute for
  actual exact combined acceptance.

Separate version 0.3.10 metadata is provisional and unpublished. It does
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

Native actual combined results, strict resource gate including the verified
0.3.9 corrective successor, independent review, and fresh eligible Windows
acceptance after reconnect remain mandatory. No production guarantee.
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
  comparisons have NOT run on this combined source.

No app topology changes or policy relaxation, no installed candidate, no
production deployment. Wait for the exact independent #87 strict/native
qualification and incorporate any required successor before full exact
combined qualification and a separate owner-approved Windows acceptance.
