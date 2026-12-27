#!/usr/bin/env bash
set -euo pipefail
BASE_DIR=$(cd "$(dirname "$0")/.." && pwd)

help=$(bash "$BASE_DIR/main.sh" -h)
grep -q -- '-a' <<< "$help"
grep -q -- '-C' <<< "$help"
grep -q -- '-e' <<< "$help"

modules=$(bash "$BASE_DIR/main.sh" -l)
for module in network time ssh password audit users access integrity kernel; do
    grep -qx "$module" <<< "$modules"
done
[[ $(wc -l <<< "$modules") -eq 9 ]]

set +e
bash "$BASE_DIR/main.sh" -z >/dev/null 2>&1
rc=$?
set -e
[[ $rc -eq 2 ]] || { echo "unexpected exit code for unknown option: $rc" >&2; exit 1; }

echo "OK: CLI help, module list and invalid-option handling"
