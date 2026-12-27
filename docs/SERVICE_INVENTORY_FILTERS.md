# Installed services — search, filters and sorting (candidate only)

**Status:** new local v0.3.1 developer candidate [#20](https://github.com/mehrdadbahrainy/wallforge/issues/20), based on owner-approved visual candidate #18. The public v0.3.0 release does not have these controls. Do not install an unpublished package on a production host; use a separately verified disposable test environment. The existing stable [English](INSTALL_v0.3.0.en.md) and [Persian](INSTALL_v0.3.0.fa.md) install guides remain applicable to published v0.3.0, not this new feature. Version metadata is 0.3.1 local candidate; the forward roadmap still reserves v0.4.0 for users/groups.

## Using the installed systemd inventory

Sign in with an authorized admin role and open **Services → Installed service units**. The four filters combine:

- **Filter services:** case-insensitive substring of unit name, ignoring leading/trailing whitespace. Clear resets only the search term.
- **Runtime:** Active, Inactive, Failed, Transitioning (activating/deactivating/reloading/refreshing), and Unknown / other. Blank or unfamiliar state is never represented as inactive.
- **Load state:** exact observed systemd load state, such as loaded, not-found, error, or unknown. Load state is not runtime state.
- **Boot policy:** exact observed policy, such as enabled, disabled, static, masked or unknown. Boot policy is not proof of present activity.

Click Unit, Load state, Runtime or Boot policy table heading (or focus and press Enter/Space) to sort, then click again to reverse. Default Unit A–Z; runtime groups order Active, Inactive, Failed, Transitioning, Unknown, with raw active/substate then name tie-break; all other columns compare their normalized labels, then deterministic ascending unit name for ties. Raw nonempty states are displayed, with explicit unknown for missing values. An empty result means no units match; an unavailable/empty inventory is shown separately. **Reset filters & sort** restores all filters and Unit ascending; **Refresh services** reloads inventory without resetting the chosen view, even if a selected value is no longer present. The controls only operate on already loaded data and never invoke services, sudo, arbitrary commands or APT operations.

Standard Docker lab remains read-only in the local container; a separately attested opt-in writable lab candidate and native service mutations remain existing allowlisted actions only. Actual installed Chrome local acceptance of exact 0.3.1 bd338cd7 passed filtering, sort/reset, catalogue navigation and real actions; see [exact evidence](LOCAL_CANDIDATE_0.3.1_ACCEPTANCE.md). Viewers do not gain access to Services. Package catalogue ([#19](https://github.com/mehrdadbahrainy/wallforge/issues/19)) is a separate development feature, not a systemd unit or evidence of installed runtime status.

The shared [UI design system](UI_DESIGN_SYSTEM.md) defines sticky desktop toolbar/table geometry, mobile breakpoints, keyboard focus, contrast and status labels. No claim is made of public release or production qualification; independent audit #7, preproduction #11, native memory #17, and strict Linux Docker validation remain open.

In the integrated local candidate, use Go to catalogue from the sticky installed-unit toolbar and Back to service inventory to navigate the two separate views without clearing filters/sort.
