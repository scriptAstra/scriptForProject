#!/usr/bin/env bash
# RC3 regressions: standards review status and report exit semantics.
set -euo pipefail
BASE_DIR=$(cd "$(dirname "$0")/.." && pwd)
source "$BASE_DIR/lib/results.sh"
source "$BASE_DIR/modules/ssh.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
RESULTS_FILE="$work/results.tsv"
CURRENT_MODULE=ssh
RESULT_COUNT=()
result_add(){ printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$CURRENT_MODULE" "$@" >>"$RESULTS_FILE"; RESULT_COUNT[$2]=$(( ${RESULT_COUNT[$2]:-0} + 1 )); }
ssh_installed(){ return 0; }
ssh_rule(){ :; }
ssh_setting_read(){ printf '3\n'; }
ssh_protocol_read(){ printf 'только SSH2\n'; }
probe(){ :; }
MODE=check
POLICY_SSH_USERS=()
req_skip(){ :; }
module_ssh_run
awk -F '\t' '$2=="SSH-07b" && $3=="REVIEW" {found=1} END{exit !found}' "$RESULTS_FILE"
RESULT_COUNT=([PASS]=145); results_ok
RESULT_COUNT=([PASS]=144 [REVIEW]=1)
if results_ok; then echo 'FAIL: REVIEW must block acceptance' >&2; exit 1; fi
RESULT_COUNT=([PASS]=144 [SKIP]=1)
if results_ok; then echo 'FAIL: SKIP must block acceptance' >&2; exit 1; fi
RESULT_COUNT=([PASS]=144 [FAIL]=1)
if results_ok; then echo 'FAIL: FAIL must block acceptance' >&2; exit 1; fi
echo 'OK: SSH-07b is REVIEW; REVIEW/FAIL/SKIP all block acceptance'
