# Service and package action dialogs — candidate-only #63

Service lifecycle actions, fixed selected-package initial installation, and reviewed
APT package installation/update (one, selected across pages, all eligible) are now
opened in accessible native modal dialogs directly from the invoking row or button.
The catalogue and installed tables remain in the page; the operation/job status stays
inline and is recovered by the existing authorized job endpoint on return.

- The dialog names the selected unit, package or selected scope immediately. Plan
  generation is read-only and shown as loading; closing cancels the client read and
  ignores late results. Every actual operation still requires the existing explicit
  risk acknowledgement and server-side authorization, CSRF, policy, plan identity
  and expiry validation. This is a presentation change, not new operation permission.
- A long plan scrolls within the dialog, with the review controls at the bottom of the
  visible dialog. Cancel/close/Escape discard a preview before submission, returning
  focus to its invoking control (or the section fallback if it is unavailable).
- While a mutation response is outstanding, acknowledgement is reset and close/Clear
  controls are disabled. The UI never retries a mutation automatically. An uncertain
  service response requires inventory refresh before further service or package
  changes; an uncertain APT confirmation invalidates the plan and verifies the job
  before any explicit new preview. Successful APT submission closes the dialog and
  presents durable job status, not a fictional progress percentage.
- Native read-only/viewer restrictions, selected service limitations, independent
  server job state, and existing Logs modal are unchanged. No active installation,
  version bump, production approval or publication is claimed by this branch.

## Candidate gates

Angular typecheck/build and component tests; actual built Chromium
`node service-action-modal-browser.mjs`, `node package-transactions-browser.mjs`,
`node service-journal-browser.mjs`, and `node selected-package-metadata-browser.mjs`.
The latter existing suites must preserve role restrictions, server eligibility,
exact plan and CSRF payloads, preview cancellation, no automatic mutation replay,
mobile controls and lifecycle retention gates. Exact integrated and installed
native/Docker validation remains mandatory.

Tracking: https://github.com/mehrdadbahrainy/wallforge/issues/63
