# P2B routed/FORWARD UI candidate (#78)

Unreleased UI-only draft based on integrated candidate #87, exact source
`f5eef4dcf4d255cbd488355123bc77a4f6de6792`. P2B backend remains separate
(#83 exact reviewed `b70c174828d26d69be3753064387ea93bded2051`). No install,
public release, main merge, production or host firewall/topology change.

## Contract and operator behavior

- Existing P0/P1/P2A and session gates still apply. The Add/Edit native
  modal adds **Routed through this host (FORWARD)** only for an IP family
  whose authoritative routeSelectors reports qualified existing live stock
  reload policy and at least two eligible forwarding-enabled links.
  The two dropdowns expose exact existing ingress/egress names and ifindices,
  never a free-form name or same-link/hairpin. Both are explicitly selected.
- Explicit non-overlapping IPv4/IPv6 source and destination IP/CIDR, nonempty
  bounded TCP/UDP numeric port sets on both sides (15 UFW units/selector),
  null old scalar bounds, and canonical direction:"route", interface:null,
  inputInterface, outputInterface. No Any/portless scope or wildcard networks.
  The server remains authoritative for management/SSH overlap, actual route
  availability, exact parsing and command compilation, concurrency, and
  rule-order/overlap. Changing family requires separate delete and create.
  No UI operation enables forwarding or changes routes, NAT, sysctl, bridges,
  interfaces or global/default policy.
- Table distinguishes host in/out and FORWARD, shows ingress → egress, filters
  by scope and either link, keeps typed protected, unavailable and opaque rows
  read-only. Global toggle is visibly blocked with known routed rows or opaque
  FWD diagnostics; native backend additionally refuses live-only drift, which
  the UI does not claim to detect independently.
- Preview verifies normalized intended networks by IP bits, protocol/action,
  both selectors, ordered link pairs, ifindices, current policy digest,
  selected row/identity and logical position. Pending review checks selected
  and result metadata, exact route bindings and protected ports; malformed
  or changed proof cannot be confirmed. Existing explicit risk acknowledgment,
  final reachability acknowledgment and independent host rollback remain.
  Failed/inconsistent responses require explicit status/refresh or rollback,
  never automatic mutation replay.
- Capability absence/unavailability is explicit, not converted into a host
  rule. Existing host-only legacy compatibility is preserved. No authorization
  from display state; server role, cookie, CSRF, revocation and independent
  Safe Apply remain unchanged.

## Qualification

`generate-route-capability-fixture.py` reproduces the checked-in JSON using
the exact backend's actual rule_capabilities, normalized_rule,
structured_rows, interface_bindings and route_bindings with deterministic
read-only link observations. It never runs mutable host commands. Source
SHA256 is recorded. Chromium exercises the built frontend against simulated
API responses; this does not establish native forwarding support. Opaque
routed inventory is unqualified/read-only; test removes that fixture via a
simulated external inventory refresh before valid mutations. Same-family
replacement is tested, not a fictional cross-family update.

The normal CI frontend-browser gate now includes the P2B regression. Hard
300 kB initial bundle error threshold, eager session/authority and pending
recovery/confirmation controls unchanged. Only already-deferred inventory
presentation CSS, host summary styling and read-only heading rendering move
out of the eager bundle.

For later integration, `native-route-browser.mjs` is the separately guarded
actual installed-browser gate, requires the backend's independently
provisioned `wf-route-in` and `wf-route-out` test topology with both families
available. Integration orchestrator must execute it while those fixture
links and forwarding are present, before backend fixture teardown. It uses
standard PAM/cookie/CSRF via installed browser and checks exact typed IPv4 and
IPv6 pairs and policy bindings, actual user-forward kernel rules, explicit
rollback, byte-exact UFW preimages and unchanged default routes/global
forwarding, no replay. No runtime topology provisioning in UI script.

UI-only branch cannot execute native route browser gate on its host-only
base. Before owner installation, merge reviewed P2B backend + this UI in a
new disposable exact candidate; require native P2B packet and native installed
browser gates with real fixture topology, all earlier P0/P1/P2A/session/
resource/role/package/security gates, exact artifact validation and fresh
isolated Windows acceptance. Prior evidence scoped to exact artifacts.

### Cloud qualification evidence

Reconstructed and saved the exact draft in the isolated cloud workspace after
Windows shutdown. Locked dependency build/typecheck passed; initial total
299,966 bytes (290,719 JS + 9,247 CSS), 299.97 kB / unchanged 300 kB hard
limit. Component 70/70 passed, including explicit prefix-name tuple ordering
matching backend Python order; unchanged authored AppComponent V8 112/112.
Actual Chrome for Testing 145.0.7632.6 built-frontend synthetic fixture suite
16/16 passed: browser readiness, session, visual system, host overview, APT
catalogue, selected package, package transactions, service journal/actions,
activity audit, firewall table/toggle/protocol/port selectors/direction, and
new P2B route. P2B includes 8 explicit applies, 6 rollbacks, 2 explicit
confirmations, both protected sides, malformed proof, same-family replacement,
individual lifecycle, read-only and mobile. An earlier legacy toggle test
caught changed exact deletion-warning copy; restored the sentence and reran
all gates successfully. No actual installed/native P2B, Windows candidate,
production or release qualification is implied by these synthetic results.
