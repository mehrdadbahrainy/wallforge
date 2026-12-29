# Host direction and discovered interface — P2A UI candidate (#75 / #77)

This interface is for the reviewed exact UFW 0.36.2-6 P2A backend only. It does
not add routed/FORWARD, interface creation, forwarding, global policy changes,
NAT, ICMP or SCTP. Current public release and installed local sample unchanged.

- The rule editor exposes Incoming to this host and Outgoing from this host
  only when the verified direction capability permits it. Interface is a
  select of actual server-enumerated names and indices, or Any interface;
  no free text, loopback, wildcard, aliases or route action. If discovery is
  unavailable, only Any interface is offered; unqualified versions keep the
  previous inbound controls and scoped externally observed rows remain
  read-only. Direction/interface is shown in structured rows, searchable
  and independently filterable; unknown remains unknown.
- Incoming without a named interface serializes to the exact previous canonical
  shape (no direction/interface keys). Switching to outgoing clears selectors
  and requires deliberate TCP/UDP plus both bounded numerical source and
  destination sets (maximum 15 UFW units per side). The server protects
  management/SSH on both sides regardless of action, addresses or interface.
  No implicit any/portless outbound or default policy update.
- The modal review compares exact submitted direction/interface and normalized
  ports; for a scoped replacement it checks the selected original identity as
  well. The returned interfaceBindings must match all selected/result name and
  ifindex values observed in the verified inventory. A reused interface name
  with different index invalidates review and requires fresh inventory; no
  automatic retry. Pending review retains exact scope, bound indices, protected
  ports, and independent rollback. A malformed/mismatched pending scope cannot
  be confirmed; rollback or status verification remains available.
- Native modal, keyboard focus, reachability acknowledgement, explicit preview
  and independent rollback remain. Optional exact raw before/after details are
  a lazy read-only presentation; pending controls and validation stay eager.
  No hard initial 300 KB budget threshold relaxed.

The exact P2A backend blob `b61e86caafd448113138e07f76b837e249ba1e88` from
`84ef49e9bd3fdd67c7e343129833899ef4527da4` (product identical to reviewed
4dad5975) generated the synthetic discovery fixture using its actual
`rule_capabilities` function. The fixture labels are deliberate and not
claiming actual hardware discovery.

## Acceptance

- Angular typecheck, production build with unchanged strict 300 KB limit,
  component-state contracts and actual Chromium protocol/P1/P2A/table/lifecycle
  fixtures. P2A checks bound names/indices, both selector requirements,
  protected source/destination, stale interface reuse, cross-scope review,
  pending mismatch refusal and rollback, mobile/focus and roles.
- Integrated candidate must set `WF_EXPECT_P2A=1` for actual installed native
  Chromium, verifying discovered interface, exact inbound/outbound payload,
  preview binding, apply and exact rollback/audit. This gate intentionally
  fails if the paired backend is absent.
- Exact corrected [#84](https://github.com/mehrdadbahrainy/wallforge/pull/84) passed installed native and isolated fresh Windows Docker packet/kernel/rollback, reboot, resource, role/security and previously strict gates, including the mandatory native installed Chromium P0/P1/P2A. Windows actual browser used two independent nested peers, 12 real rollback workflows across IPv4/IPv6 TCP/UDP, reversed incoming interface to prove the other link positive, scoped outgoing deny and adjacent/wrong-link allow, two protected 409 rejections, zero confirm/replay, exact audit and cleanup. The hosted fixture now observes each actual app-issued preview POST and raw response in the browser, waits for exact rejection and settled controls even with delayed identical errors, and never replays requests. Native Chromium avoids lost CDP response bodies through an untouched original fetch response plus passive clone, DOM evidence and authoritative pending GET. See [exact acceptance](LOCAL_CANDIDATE_0.3.8.md) for all CI limitations; no production/public qualification implied.

See [#75](https://github.com/mehrdadbahrainy/wallforge/issues/75),
[#77](https://github.com/mehrdadbahrainy/wallforge/pull/77), and the
[separate routed/FORWARD scope #78](https://github.com/mehrdadbahrainy/wallforge/issues/78).
