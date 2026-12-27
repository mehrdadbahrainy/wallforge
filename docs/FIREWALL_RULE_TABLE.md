# Structured firewall rule review (unreleased candidate)

Owner feedback on the installed 0.3.3 lab: a fifty-rule workflow showed a lengthy raw list before the operation form and a pending review below 100 lines. The structured interface in issue #46 directly exposes a paginated, searchable server-authoritative list while preserving rule sequence and exact identity.

- The authenticated structured endpoint in #47 is required; labels are rendered from host normalized fields, not parsed UFW strings. Unsupported/protected rows have explicit reasons; no row edit/delete without a verified current snapshot and identity.
- Add, Edit and Delete open one preview form. Edit is prefilled from normalized rule data. Write requests still require administrator authorization, CSRF, explicit risk acknowledgement, host preview and reachability confirmation; stale conflicts require selecting again.
- Pending confirmation, expiry, check and rollback remain available above long rule data; full exact before/after snapshots are expandable. A textual delta excludes displayed numbering only; order remains significant. Expiry is not proof of rollback; a fresh host query and audit establish the outcome.
- The raw output is a read-only optional diagnostic. Viewer and restricted lab cannot change rules, and may see only raw diagnostics if the authoritative route is unavailable.
- Individual rule enable/disable remains unavailable until #48's transactional recovery/order guarantees are qualified. Global UFW control is distinct. No simulated toggle.
- Desktop sticky shell, bounded page size, keyboard action focus, and table-only mobile horizontal scrolling. Tests use actual Chromium synthetic contract plus separate integrated installed-host qualification. This document does not claim release or production readiness.

## Candidate lifecycle extension (#48)

When the verified host advertises toggle support, the table shows **desired order** separately from the active UFW number. Disabled rows are saved in the host's transactional desired state, not enforced in UFW. Enable restores at the host-validated position; Discard removes only the saved disabled rule. Edit and Delete require an enabled rule. Protected/unmanaged rows remain unavailable, and global UFW state changes are disabled while saved disabled rows exist. Drift requires local-console review; no automatic reinsert or reconciliation.

Every lifecycle operation uses the exact server snapshot/identity and active index (or null for a disabled row), action-specific preview, explicit acknowledgement, apply, external reachability verification, and confirm or independent rollback. The preview and pending view show target, logical order and desired state transition (including after reload); discard shows unchanged active UFW snapshots yet a distinct saved-state removal. Malformed lifecycle metadata cannot be confirmed. This is a separate unpublished candidate; scope requires exact integrated native and local Docker acceptance before handoff.

While a rule editor is open, the table explicitly explains why other action controls remain disabled and provides Return to open editor / Cancel open editor; protected controls stay disabled after cancellation.

Deletion is explicitly destructive: the exact selected rule and active-to-absent transition appear in the preview; the acknowledgement includes agreement to remove it, the apply button is **Delete with rollback**, and the pending view after reload offers **Confirm deletion** only after external connectivity verification. Cancelling the editor does not mutate; rollback and the independent timer remain unchanged.

## Modal action workflow (#63)

All firewall Add/Edit/Delete/Enable/Disable/Discard and global UFW action editors, previews and pending confirmation/rollback now use a native modal dialog, with native focus containment, immediate viewport placement and focus returned to the triggering control on cancellation. Escape cancels an un-applied editor only when no request is in flight; it never confirms or rolls back. After apply, Close review or Escape hides the modal without changing host state. The visible pending banner and independent host deadline remain; Review pending change reopens the dialog and navigation/reload restores the persisted change. Exact desired transition, target, protected ports, full snapshots, explicit reachability confirmation and rollback remain eager and available. On narrow screens the modal alone scrolls. No mutation is dispatched merely by opening, closing, or navigating.
