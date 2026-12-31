#!/usr/bin/env bash
# Offline command fixtures for narrowly scoped CI Snap retry; never contact a store.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/bin/sudo" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
test "$*" = "snap install multipass"
count=0
[[ ! -e "$RETRY_ATTEMPTS" ]] || count=$(cat "$RETRY_ATTEMPTS")
count=$((count+1))
echo "$count" >"$RETRY_ATTEMPTS"
case "$RETRY_CASE" in
  success) exit 0 ;;
  retry) [[ "$count" = 1 ]] || exit 0 ;;
  exhausted) ;;
  wrong_status) echo 'unexpected HTTP status code 401 via GET to "https://api.snapcraft.io/v2/assertions/snap-revision/fixture"'; exit 42 ;;
  wrong_origin) echo 'unexpected HTTP status code 408 via GET to "https://other.invalid/v2/assertions/fixture"'; exit 42 ;;
  bad_signature) echo 'assertion signature verification failed'; exit 42 ;;
  *) exit 99 ;;
esac
echo 'unexpected HTTP status code 408 via GET to "https://api.snapcraft.io/v2/assertions/snap-revision/fixture"'
exit 42
MOCK
cat >"$tmp/bin/snap" <<'MOCK'
#!/usr/bin/env bash
test "$*" = "list multipass"
echo checked >"$RETRY_LIST"
MOCK
cat >"$tmp/bin/sleep" <<'MOCK'
#!/usr/bin/env bash
echo "$1" >>"$RETRY_BACKOFF"
MOCK
chmod +x "$tmp/bin/"*
for spec in success:1:0 retry:2:0 exhausted:3:42 wrong_status:1:42 wrong_origin:1:42 bad_signature:1:42; do
  IFS=: read -r scenario attempts expected <<<"$spec"
  export RETRY_CASE="$scenario" RETRY_ATTEMPTS="$tmp/attempts" RETRY_LIST="$tmp/list" RETRY_BACKOFF="$tmp/backoff"
  rm -f "$RETRY_ATTEMPTS" "$RETRY_LIST" "$RETRY_BACKOFF"
  rc=0
  PATH="$tmp/bin:$PATH" GITHUB_ACTIONS=true bash ops/ci/install-multipass.sh >"$tmp/log" 2>&1 || rc=$?
  test "$rc" = "$expected"
  test "$(cat "$RETRY_ATTEMPTS")" = "$attempts"
  if [[ "$expected" = 0 ]]; then test -f "$RETRY_LIST"; else test ! -f "$RETRY_LIST"; fi
  case "$scenario" in
    retry) test "$(cat "$RETRY_BACKOFF")" = 15 ;;
    exhausted) test "$(cat "$RETRY_BACKOFF")" = $'15\n30' ;;
    *) test ! -e "$RETRY_BACKOFF" ;;
  esac
done
echo 'PASS exact assertion 408 retry, bounded attempts/backoff, signature and unrelated failures not retried.'
