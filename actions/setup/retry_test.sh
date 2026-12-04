#!/usr/bin/env bash
# Tests retry.sh with fake go and sleep commands on PATH.
set -euo pipefail

retry="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/retry.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/go" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_DIR/go-calls"
attempt=$(wc -l < "$FAKE_DIR/go-calls")
IFS=, read -ra statuses <<< "$STATUSES"
exit "${statuses[$((attempt - 1))]}"
FAKE
cat > "$tmp/sleep" <<'FAKE'
#!/usr/bin/env bash
echo "$1" >> "$FAKE_DIR/sleeps"
FAKE
chmod +x "$tmp/go" "$tmp/sleep"

fail() { echo "FAIL: $*" >&2; exit 1; }

# run <statuses> <want exit> <want go calls> <want sleeps>
run() {
  rm -f "$tmp/go-calls" "$tmp/sleeps"
  touch "$tmp/sleeps"
  local got=0
  PATH="$tmp:$PATH" FAKE_DIR="$tmp" STATUSES="$1" "$retry" go mod download 2>/dev/null || got=$?
  [ "$got" = "$2" ] || fail "statuses $1: exit $got, want $2"
  [ "$(wc -l < "$tmp/go-calls" | tr -d ' ')" = "$3" ] || fail "statuses $1: want $3 go calls"
  [ "$(sort -u "$tmp/go-calls")" = "mod download" ] || fail "statuses $1: args not passed through"
  local sleeps
  sleeps=$(paste -sd' ' "$tmp/sleeps")
  [ "$sleeps" = "$4" ] || fail "statuses $1: sleeps '$sleeps', want '$4'"
}

run 0 0 1 ""
run 1,1,0 0 3 "5 10"
run 1,1,1,1,7 7 5 "5 10 20 40"
echo "PASS"
