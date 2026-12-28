# Session renewal — unpublished local 0.3.9 candidate (#81)

This combined experimental branch retains the independently qualified and
owner-installed 0.3.8 P2A direction/interface source (#84), its evidence (#86),
and the independent #81 session implementation. Exact combined qualification
was mandatory and now passed native Ubuntu, strict comparison and authored coverage on exact 7e7b8a0. Fresh Windows acceptance remains outstanding while the owner's PC is offline; prior evidence applies only to its original artifact. [Exact qualification](LOCAL_CANDIDATE_0.3.9.md).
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
  server; same-lease renewal does not discard an operator's draft. Lease and
  server-time metadata are captured atomically; an older shorter observation
  is ignored without extending authority, then checked authoritatively. Different
  session/identity or role/mode clears the protected view. Fresh sign-in and
  recovery obtain a new authenticated CSRF token before exposing host controls;
  missing/malformed tokens fail closed, and explicit renew/logout obtains a
  fresh token when absent without replaying a failed request or crossing identity.
  The CSRF response and explicit renew/logout carry the same public continuity
  label, checked against the registry-bound cookie (never an authenticator).
  An invisible replacement cookie in another tab cannot let a stale tab adopt
  that lease's token or renew/revoke the replacement lease.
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
active/definitively inactive/unavailable result, and does not widen sudo privileges
or disclose hashes. NSS/PAM operational faults are unavailable, not account denial.
Status broker unavailability fails closed (HTTP 503 and management lock), not
a fabricated account-lock finding. Explicit registry-bound CSRF logout may
still revoke the operator's own lease when this broker is unavailable; it never
grants host access. Observed account lock/group removal revokes
the leases; unlocking/re-adding does not restore them.

## Qualification

Required existing strict gates are unchanged, including 300 kB initial
frontend, authored AppComponent/API source coverage, native/managed resource
gates, exact P0/P1/P2A packet and Safe Apply rollback/boot acceptance, signed
package/role/CSRF gates, and fresh local isolated Windows Docker acceptance.
Read-only Overview summary rendering, optional raw pending-snapshot details,
and the sidebar navigation presentation/styles are loaded immediately as separate
chunks. The main navigation host, session warning, protected workspace authority,
exact pending counts, recovery controls, deadlines and rule validation remain eager.
No initial budget increase or acceptance-gate relaxation; current exact lockfile
integration build is 299.93 kB out of 300 kB.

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
PAM real integration separately checks active account lock/expiry, renewal,
CSRF and unavailable broker recovery. The prior native test now demonstrates
API 401 plus the independent root agent locked-account guard directly; existing
reboot and performance fixtures assert invalidated cookies after API restart
and sign in again before their unchanged measurement warmup/gates. Exact full native/strict/coverage and scoped independent review are complete; fresh Windows acceptance remains pending. [Exact evidence](LOCAL_CANDIDATE_0.3.9.md). #7/#11/#17 remain open.


### Native resource regression investigation (candidate 0c8044a)

The unchanged strict comparison (`52195322011`, candidate job `161404328696`) was red: API private growth after five warmup plus thirty measured inventory/journal pairs was +16,312, +17,420, +16,672 KiB (strict limit <16,384 KiB); its instrumented sample was +16,988 KiB. Historical baseline's three independent uninstrumented runs were +15,256/+15,764/+15,828 KiB. Candidate private dirty/anonymous growth dominated while file clean stayed nearly flat. In run 3, API descriptor counts increased by approximately ten per five pairs then dropped during collection, versus historical baseline approximately 249–251. These are native observations, not proof of a managed leak or a causal RSS estimate by themselves.

Two exact-code local probes found real avoidable churn: a fixed unprivileged process fixture exercising `PamAuthenticator` forty times with no GC increased open FDs from 68 to 108; explicit lifetime ownership of redirected stdin/stdout changed 67 to 67 under equivalent no-GC conditions. Role authorization used to construct the entire local passwd/group inventory twice per protected request. An unchanged-semantics streaming scan using fresh files reduced managed bytes per check from 76,603 to 27,616 in a deterministic 50-account/71-group fixture (64% reduction), and 40,503 to 20,719 using the probe environment's 23 accounts/51 groups. Regression tests enforce role parity, immediate role change observation, allocation reduction and FD ownership before collection. No result or status is cached; both pre-/post-PAM fresh role reads, exact PAM broker/credential protocol, cancellation, revocation, lease validation and CSRF remain in place. Native strict independent comparisons must pass on the corrected exact source; neither the original thresholds nor warmup/measurement count, server GC setting, or diagnostic criteria have changed.

### Follow-up native resource regression (d08a62b and integrated 78323563)

The first correction genuinely removed descriptor growth and improved native p95, but did not yet meet the unchanged strict API private-memory gate. Exact session candidate d08a62b (comparison `52198298303`, candidate job `161413931052`) measured +17,288/+16,448/+16,472 KiB across independent uninstrumented runs, vs same-run historical baseline +15,560/+16,012/+15,724 KiB. Integrated candidate 78323563 measured +17,060/+16,912/+16,888 KiB, also red; its p95 was ~1053/1120/1141 ms. The FDs were stable (251→253 in representative run), anonymous private dirty and file private dirty accounted for the growth, and last collection live managed generations were about 3.1 MB for both arms. Instrumented final committed GC was ~23.46 MB candidate vs ~23.27 MB baseline; 54.8 MB allocated over ~203 s candidate vs 76.5 MB over ~299 s baseline (different runtime throughput; not proof of a managed retention leak). These data establish the private growth gate failure, not a unique causal model.

A second controlled probe rejected naïve `File.ReadAllText` parsing (41.8 KB/check vs existing 27.6 KB fixture). A bounded caller-owned 4096-char scratch span with unbuffered FileStream and StreamReader decoding reduces role checks to 3,808 bytes/check on the 50-user/71-group fixture and 3,887 on the 23-user/51-group local fixture (vs d08a's 27,616 and 20,719). The 512-byte decoder variant was at least as fast as the 1024-byte variant in the same fixed local benchmark (~0.071 vs ~0.088 ms/check), and preserves BOM/UTF8 replacement and CR/LF/CRLF behavior. Larger files rewind the same open stream and use the original line-wise decoder; no unbounded whole-file copy, no authorization cache, no role check skipped, no PAM/CSRF/revocation changes. Permanent tests cover exact mixed line endings/encodings, invalid numeric fields, 4095–8200 character boundaries, long memberships and malformed UTF8 as well as previous parity, fresh role change, descriptor cleanup and new <=8 KiB managed-allocation budget for the small-file fixture. Another exact native strict run is required; no changes to thresholds, warmup, sample count or GC settings.
