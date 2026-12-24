#!/usr/bin/env bash
# Runs the quick start of README.md as written, and checks what it promises.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$root" && go build -o "$work/bin/collar" ./cmd/collar)
export PATH="$work/bin:$PATH"

sed -n '/<!-- quick-start -->/,/<!-- \/quick-start -->/p' "$root/README.md" |
  awk '/^```sh$/ {on = 1; next} /^```$/ {on = 0} on' >"$work/steps.sh"
cd "$work"
# The refused write exits with an error, so the steps run without -e.
bash "$work/steps.sh" >"$work/output.txt" 2>&1 || true
cat "$work/output.txt"

for expected in '"authorized_read":true' '"scope_refused":true' '"read_recovered":true' \
  'Docking Collar is serving this local document.' 'CALL_REFUSED' '"state":"OBSERVED"'; do
  grep -qF -- "$expected" "$work/output.txt" || { echo "The quick start did not print: $expected" >&2; exit 1; }
done
[ "$(cat "$work/my-collar/workspace/notes/today.md")" = "First note" ]
