#!/usr/bin/env bash
# GitHub-hosted CI only: retry the exact observed transient Snap Store assertion HTTP 408;
# snapd itself must fetch and verify all signed assertions on every successful installation.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
for attempt in 1 2 3; do
  : >"$log"
  if timeout 180s sudo snap install multipass >"$log" 2>&1; then
    cat "$log"
    snap list multipass
    printf 'PASS Multipass installed with standard signed Snap Store assertions (attempt %s).\n' "$attempt"
    exit 0
  else
    rc=$?
    cat "$log" >&2
  fi
  if [[ "$attempt" == 3 ]] || ! grep -Eq 'unexpected HTTP status code 408 via GET to "https://api\.snapcraft\.io/v2/assertions/' "$log"; then
    printf 'Multipass installation failed, no eligible further assertion retry (exit %s).\n' "$rc" >&2
    exit "$rc"
  fi
  printf 'Transient signed assertion fetch HTTP 408; retrying the same installation after %ss.\n' "$((attempt * 15))" >&2
  sleep "$((attempt * 15))"
done
