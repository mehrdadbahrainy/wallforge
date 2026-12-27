# Per-rule lifecycle — isolated development draft (#48)

UFW has no individual rule enable/disable flag. This draft uses the existing actor-bound Safe Apply transaction and never substitutes the global firewall switch. It is not shipped in public v0.3.0 or the existing local 0.3.3; native, Docker, browser integration and production qualification are separate.

## API and ordering

The existing structured GET contains snapshot-bound row identities. With valid mapped active configuration, `toggleSupported:true`. A row has `logicalPosition` (1-based desired order); active rows retain their current numbered UFW `position`; disabled rows have `position:null`, `enabled:false`, and the saved normalized `rule`. They are not active kernel rules. Disabled identities are derived from a random internal ID plus the entire current snapshot; never reuse an old identity or infer a disabled rule from missing UFW output.

Use existing `POST /api/host/firewall/changes/preview` with `{operation,index,rule:null,snapshot,identity}`:
- `rule-disable`: currently active, editable, unprotected numbered row; removes exactly that active rule and stores original desired position/rule.
- `rule-enable`: disabled row, `index:null`; checks current protected ports, exact snapshot, identity, overlaps and syntax, reinserts only the saved normalized rule at its validated per-family position.
- `rule-discard`: disabled row, `index:null`; explicitly removes desired state without changing the active UFW inventory. This is distinct from enabling or deleting an active rule.
- Preview may return `selectedRule` and `logicalPosition` for explicit review. Apply/confirm/rollback retain existing CSRF, actor, timers, audit and acknowledgement semantics. Never automatically retry a mutation or confirm based solely on a successful HTTP response.

Create/edit/delete active rows remain possible while disabled rows exist; the root agent recalculates logical positions atomically. Editing a disabled rule is not supported: explicitly enable then review/edit (or discard and create). A later overlapping active rule can block re-enable; no automatic removal. Management/SSH port ranges are protected at preview and apply. The global firewall enable/disable operation is conservatively blocked while any desired disabled rows exist. This is visible and does not change firewall state.

## Durable recovery and local-console limitations

Root-owned `/var/lib/wallforge-agent/disabled-rules.json` (0600, bounded 256 KiB, version 1) stores the exact active UFW fingerprint and disabled records (random IDs, normalized rule, logical positions). State is absent if no disabled records remain. File is read without following links and rejected for wrong ownership/type/mode, limit, invalid schema/positions or drift. A confirmed disabled rule never inserts itself on daemon start or boot. A changed UFW managed configuration blocks further mutations until local-console review; no automatic repair/rebase/reinsertion. Raw prior read-only status remains available for diagnosis. UFW unmanaged/complex rules are preserved read-only and unverified mappings prevent mutation.

The root agent writes its existing durable pending journal **before** changing UFW or state. It contains byte-exact UFW preimage, the exact disabled state bytes or absence, actor, deadline and boot identity. State writes are atomic, fsync both data and directory; deletion is directory-fsynced. On failure, expired confirmation, explicit rollback, agent restart or boot, recovery restores UFW files/live state AND disabled file bytes/presence; the journal is removed only after both verify. At boot the preimage is restored before UFW loads. Existing pending journals without the new field remain recoverable. Confirm verifies both actual postimages; no package or external kernel mutation is inferred safe. The existing independent host timer remains.

Before downgrade to any older binary that does not understand disabled desired state, explicitly restore/discard disabled rules after reviewing them, then take verified local backup of UFW and agent state. Never remove state casually or hand-edit the fingerprint; backup and local-console recovery require administrator review. External package scripts or local UFW changes may produce an intentional fail-closed state conflict. No production authorization or universal rollback guarantee.

## Acceptance

Unit tests cover multiple disabled IPv4/IPv6 rules with preserved ordering, active CRUD while disabled, protected/overlapping/stale rule refusal, external drift, explicit rollback, timeout and reboot state preimage, state-write failures and untrusted state paths. Native disposable Ubuntu must prove actual IPv4/IPv6 ingress, exact two-part rollback and boot recovery; isolated writable Docker must prove live kernel rules and separate state. Current draft not yet independently qualified. No active sample or public release changes.
