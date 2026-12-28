# Session renewal — unpublished local 0.3.9 candidate (#81)

This **session-only** branch starts from the owner-accepted, unpublished 0.3.7
P1 source. It is not the separate P2A direction/interface candidate (#84).
No public release, main merge, migration, production use or replacement of
the current local lab is authorized merely by building this draft.

## Operator behavior

- Sign-in still requires a genuine local Ubuntu PAM password and authorized
  Linux group. After sign-in the idle limit is **20 minutes**, with a separate
  absolute limit of **8 hours** from the fresh sign-in.
- Visible, trusted click/key/wheel/touch input can make an explicit authenticated
  renewal request at most once per 30 seconds in the browser. Background API
  polling, focus, visibility changes, programmatic scroll and synthetic input do
  not renew. The last two minutes display an actual native session warning
  above an already open action dialog. Continue keeps the same draft and sends
  only the renewal request; the absolute warning cannot extend the 8-hour cap.
- At the indicated expiry management controls lock while the server is checked.
  Invalid/expired/revoked sessions return to sign-in. A failed verification
  never extends authority. Cross-tab messages are only hints to re-read the
  server; same-lease renewal does not discard an operator's draft. Different
  session/identity or role/mode clears the protected view.
- Login expiry does not confirm, replay or roll back a server operation
  automatically. Safe Apply's separate root-owned recovery timer still
  enforces the existing deadline, whether a session expires, the browser
  closes, or connectivity fails. Unapplied drafts are not sent on renewal.

## Security boundary

The in-memory server registry is bounded (4,096 leases, 32 per account).
A 256-bit random handle stays inside the protected Secure/HttpOnly/SameSite
Strict session cookie and is bound to the exact account and original ticket
timestamps. The separately generated public continuity label is not a
credential and cannot authorize a request. No browser credential storage or
refresh token is introduced. Data Protection persistence does not restore
leases after an API process restart. A monotonic elapsed-time check and the
absolute/idle wall-clock deadlines must both be valid; simultaneous renewal
and revocation are serialized. Renewal is CSRF-protected POST only, with a
15-second duplicate-renewal coalescing interval; it re-protects the cookie
without changing its original absolute lifetime. Ordinary GETs cannot extend it.

Every protected request verifies current Linux role and the account's
PAM account-management status, including a locked/empty local shadow entry.
The existing fixed-argument root PAM helper accepts a zero password-length
status frame on stdin only; actual login rejects that frame and empty passwords.
The root helper checks account status without performing password
authentication or answering an authentication prompt, exposes only the
active/inactive result, and does not widen sudo privileges or disclose hashes.
Status broker unavailability fails closed (HTTP 503 and management lock), not
a fabricated account-lock finding. Observed account lock/group removal revokes
the leases; unlocking/re-adding does not restore them.

## Qualification

Required existing strict gates are unchanged, including 300 kB initial
frontend, authored AppComponent/API source coverage, native/managed resource
gates, exact P0/P1 packet and Safe Apply rollback/boot acceptance, signed
package/role/CSRF gates, and fresh local isolated Windows Docker acceptance.
Only read-only Overview summary rendering is split farther from the eager
bundle. Pending recovery controls and rule validation remain available in the
eager firewall interface.

The added deterministic registry/HTTP tests assert exact 20-minute idle and
8-hour cap boundaries, non-sliding reads, CSRF, concurrent renewal, terminal
revocation, unknown cookies/restart, bounded capacity and unavailable status.
Actual Chromium fixture tests must verify warning above a populated native
dialog, Continue preserving the local and other-tab draft without mutation,
trusted versus synthetic/passive input, authoritative expiry, network lock
and cross-tab sign-out. Actual installed native Ubuntu CI uses the normal
unshortened 20-minute idle deadline, two genuine PAM sessions, independent
Safe Apply pending expiry/browser close, verified exact recovered snapshot and
byte-for-byte UFW preimage, and no confirmation/replay. The 8-hour boundary is
tested deterministically (not an eight-hour real-time CI wait).
PAM real integration separately checks active account lock/expiry, renewal and
CSRF. Qualification is pending until the exact artifact, native/Windows and
independent review evidence is available. #7/#11/#17 remain open.
