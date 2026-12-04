#!/usr/bin/env bash
# Regression: docker exec must receive the actual reset password, not only a name.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/bin"
cat > "$TMP/bin/docker" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$CAPTURE"
cat >/dev/null
MOCK
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH"
export CAPTURE="$TMP/args"

run_reset() {
  local kind=$1 container=$2
  : > "$CAPTURE"
  "$ROOT/reset-password.sh" -m docker --exec "$kind" -c "$container" \
    -U artex -W db-pass -d artex -p fixture-password -y >/dev/null
  grep -F -- 'ARTEX_RESET_NEWPASS=fixture-password' "$CAPTURE" >/dev/null
  grep -F -- 'PGPASSWORD=db-pass' "$CAPTURE" >/dev/null
}
run_reset docker fixture-container
run_reset compose postgres
printf '%s\n' 'reset-password docker environment tests passed'
