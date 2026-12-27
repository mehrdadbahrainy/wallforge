# WallForge UI design system — integrated local v0.3.4 candidate

This guide describes source in the experimental local v0.3.4 candidate (owner-approved visual baseline from local 0.3.1), not the published v0.3.0 package. No release or production qualification is implied. [Brand artwork](BRANDING.md) remains approved and byte-preserved. The design is a compact, calm, dark host administration console, with orange reserved for intentional focus and primary actions. Avoid decorative chrome and repeated status prose; do not remove an operational warning, acknowledgment or role boundary merely to save space.

## Reusable framework

* `frontend/src/design-tokens.css`: the application-wide CSS custom-property contract; add or amend semantic tokens here rather than defining arbitrary colors on each screen.
* `frontend/src/styles.css`: shell, navigation, page headings, section toolbar, metrics, panels, notices, alerts, state messages, buttons, forms, tables, login, responsive and focus rules.
* `frontend/src/inventory-patterns.css`: shared optional filter, inventory toolbar, package metadata and journal patterns, loaded with the noncritical service view. Other inventory views can reuse these styles without copying rules.
* `frontend/public/ui/icons.svg`: small local stroke icon sprite; 20px navigation icons (18px mobile). Icons support text labels rather than replacing them. Do not edit the approved brand artifact to add icons.
* Standalone presentation for service management, local inventory, history and recent activity. Explicit deferred loading/error states. Safe Apply and active pending-change recovery controls remain eager; no authentication, backend privilege or mutation contract changes.

## Tokens

| Role | Value | Use |
|---|---|---|
| Brand navy / orange / light | #041C32 / #FF5800 / #EDF3FA | Approved identity, CTA, logo/primary text |
| Background / shell / panel | #081522 / #0C1C2C / #112335 | Canvas, header/nav, cards |
| Raised / hover / field | #172D41 / #1B344A / #0A1928 | Secondary surface, hover, dark controls |
| Primary / muted / subtle text | #EDF3FA / #B0C2D4 / #93A9BD | Readable hierarchy |
| Border / control | #354F67 / #648099 | Surface outline / interactive boundary |
| Accent / focus | #FF9A68 / #FFAD7C | Context and focus |
| Success text / background | #A4E7BC / #16392F | Active/succeeded, with label |
| Warning text / background | #FFD399 / #38291C | Restricted, pending or caution, with text |
| Danger text / background | #FFC0C5 / #42232C | Error/failure, with description |

Primary action uses #131B23 text on #FF5800; hover #FF7B32. Keep success/warning/failure explicit with text, not color alone. Input text/field contrast 15.90:1 and control boundary/field 4.30:1 in Chromium fixture; primary action 5.50:1. This is measured for selected controls, not a complete WCAG audit.

Typography: Inter when locally available, system-ui, Apple/Segoe UI fallback, no network font dependency; base 15px/1.5 desktop and 14px mobile. Headings line-height 1.25; page title 1.65–2rem, weight 750; panel title 1.2rem/720; section title 1.05rem/700; body and control labels .88–.92rem, weights 550–680; captions .8–.85rem; micro labels .72–.78rem, 650–730. Monospace ui-monospace/Consolas for identifiers, rules and log values, .84rem/1.5.

Spacing scale 4/8/12/16/20/24/32px; shared gap 12px and panel-padding 20px (16 mobile). Surface radii 7/11/15px; chips/pills round. Avoid gratuitous white space above operational content.

## Component rules

* Page header: concise context, one H1, short description and at most one top action; section toolbar for local controls. Metrics use four columns desktop, two at <=1100px, one <=360px.
* Buttons: shared .button primary/outline/ghost, min-height 42px, padding 9px 15px, radius 7px; compact table actions min-height 32px and padding 6px 10px. Use explicit labels for dangerous operations and visible disabled state. Do not hide required acknowledgments or substitute icons for recovery controls.
* Forms: 44px minimum height, 10px 12px padding, dark field, visible boundary and labels; checkboxes 18px plus clickable label. All focus-visible controls use 2px focus ring with 3px offset, except shell/nav inset to avoid clipping. Disabled states visibly muted; preserve native semantics and keyboard. Browser-native select uses dark color scheme.
* Filter: visible label, search icon, dark 44px input with search term, explicit result count and Clear; avoid placeholder-only labels. For the separate installed-service filter/sort enhancement (#20, local v0.3.1 candidate only), the desktop toolbar is a two-row grid with shared 122px sticky height: heading/count/reset above unit-name, runtime, load state and boot policy controls. Search trims and ignores case; state controls intersect. Keep selected filter across Refresh, show count and reset both filters and sort. At <=900px search spans the two-column fields grid. Do not introduce nested vertical scroll. Read-only mode described once before the grid; package details expandable in lab (counts visible), native package controls remain visible. Distinguish loading, unavailable, genuinely empty and no matches.
* Tables: shared table wrapper, 8px 11px cell padding, 0.88rem text, headers .78rem/730; subtle alternating rows, visible hover, status text and stable column labels. Desktop wide sticky table headers use row wrapping and sticky top 0; Services headers use the matching 122px offset under sticky filter. Sortable column headers are real buttons with aria-sort on the currently sorted header and a text-backed directional indicator; keyboard Enter/Space works, toggling direction, with deterministic unit-name tie-break. At <=1100px long tables independently scroll horizontally, never require horizontal document scrolling. Avoid independent inner vertical scrolling. Journal messages wrap with monospace text and timestamps.
* Notice vs alert: informative context, explicit warning, error message and success states each have semantic colors; pending firewall confirm/rollback status stays evident after navigation, with eager controls. Never imply success for unverified service operation, inventory unavailable or read-only capabilities.

## Shell geometry and responsive acceptance

Desktop width >=701px: authenticated shell height 100dvh and body/document stays at scrollY=0. Top bar flex at least 76px; side nav 220px grid column. The sole content viewport is .content full available width, ending at browser right edge; .content-inner max-width 1480px constrains reading width but has no vertical overflow. Use dark color scheme/scrollbar colors/gutter on the outer main viewport. Sidebar can scroll independently only if its own navigation does not fit. Header/nav are stable when content scrolls. At 1920x889 in the previously accepted #18 fixture: main right=1920, toolbar top/main top=77.203px; toolbar bottom and service heading top=163.203px; header/document scrollY=0. The installed-service filter enhancement increases the toolbar offset to 122px; independent geometry regression asserts heading top equals toolbar bottom, while shell alignment is unchanged. At <=700px use natural document scrolling, horizontally scrollable labeled nav, responsive cards, and no document horizontal overflow (tested at 390 and 320px). Do not move scrollbar onto a centered max-width wrapper or nest main vertical scrollers.

## Selected journal dialog (next development #45)

When the selected-package Logs button is used, render a native modal top-layer panel immediately; do not append the data beneath long inventory. Use shared semantic surface/border/notice/control/focus tokens; fixed service title and close action remain visible, only the journal body scrolls. Accessible exact unit name on trigger, keyboard focus inside panel, Escape/Close return focus, local timezone and per-entry timestamp, wrap plain text including long/untrusted message strings, local filter of at most 50 loaded entries, current loading/empty/error/retry states. Do not copy externally or expose raw credentials. Cancel read when closing or leaving; no new API, role, log units or server mutation. Desktop/mobile verification with 150 service rows and 320/390 widths; existing 180 workflow still includes opening/closing journal, no threshold change. [Guide](SERVICE_JOURNAL_UI.md).

## Regression and governance

Every screen change must reuse these primitives or explicitly document a new semantic reusable token/pattern. Update this guide and brand/design decisions before merging, verify both roles and read-only vs native labels, visible focus, contrast and keyboard behavior, mobile 390/320 and 1920x889 geometry. `frontend/visual-system-browser.mjs` takes at least 22 screenshots with synthetic fixtures and asserts geometry, states and selected contrast; `frontend/browser-readiness.mjs` verifies both roles and scroll/focus; `frontend/safe-apply-browser.mjs` checks production build lifecycle/rollback. CI uploads visual evidence. Screenshots are fixtures, not proof of actual host operations.

Candidate local build initial 267.86 kB raw /70.59 kB estimated wire compared to integrated base 259.88/68.69; +7.86 kB over the unchanged 260 kB soft warning. Noncritical presentation is split; safety-critical controls stay eager. Do not relax bundle thresholds or weaken recovery to remove a warning. A full redesigned package local acceptance and strict native/Linux qualification are separate; known issues #7 (independent audit), #11 (production qualification), #17 (intermittent native memory threshold) remain open.

## Installed service filter semantics (unreleased enhancement #20)

See [installed-service inventory guide](SERVICE_INVENTORY_FILTERS.md) for user-visible filter and sorting semantics. Runtime active/inactive/failed/transitioning/unknown are distinct; absent or other values never become inactive. APT package discovery is separate from systemd inventory.

Integrated Services and APT Catalogue panels have native in-page jump links with visible keyboard focus and focusable heading targets. Keep the two views' state independent; at desktop only the main viewport scrolls, mobile uses natural document scrolling.

## Local 0.3.2 candidate — package transaction composition

Experimental local 0.3.3 stabilization #41: serialize view-scoped read-only service/job/list requests, distinguish loading, unavailable and last observed state, keep selected names through bounded retry/exhaustion and explicit Refresh. For the one known broker-contention 409 only, two backoff retries (300/700ms); no mutation or stale confirmation replay. Disable operation controls while dependent reads are queued/active; cancel on navigation. Exact 0.3.3 actual installed Chrome passed five genuine automatic recovery trials with no manual refresh or mutation replay; optional local only.

In-page Installed package updates, APT catalogue and service inventory navigation preserve existing systemd filters and fixed desktop shell. Reuse shared panel, notice, alert, button/ghost/outline/primary, label/input/checkbox, state-pill and table classes. Package plan facts use four desktop/two mobile cards; exact dependency/versions/origin table scrolls horizontally only on narrow screens. Server availability/blocked/expired/error states, explicit consent, queued/running/failed/interrupted/succeeded text and explicit no guaranteed rollback; known blocked entries never silently become eligible. Status is read again on navigation, no percentage invented, no cancel affordance. Separate UI fixture evidence is not real APT execution. [Feature help](PACKAGE_TRANSACTIONS_CANDIDATE.md).

For the explicitly named UFW/OpenSSH absent-only operation, preserve distinct warning and confirmation in the selected-package panel, never label the operation an upgrade or generalized install; lock further package operations until fresh inventory. Terminal transaction status should show observed version and verified match vs unverified/unknown where available, including partial failure.
