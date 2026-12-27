#!/usr/bin/env bash
# Fixture-only regression checks; no changes to system security configuration.
set -euo pipefail
BASE_DIR=$(cd "$(dirname "$0")/.." && pwd)
source "$BASE_DIR/lib/preflight.sh"
source "$BASE_DIR/lib/astra_controls.sh"
source "$BASE_DIR/lib/results.sh"
source "$BASE_DIR/modules/time.sh"
source "$BASE_DIR/modules/ssh.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
expect_fail(){ if "$@"; then printf 'FAIL: expected rejection: %s\n' "$*" >&2; exit 1; fi; }
# Exact response and status-code handling: do not infer state from an arbitrary response.
fixture_control() { printf '%s\n' "$fixture_value"; return "$fixture_rc"; }
astra_cmd=fixture_control
fixture_value=ENABLED; fixture_rc=0; [[ $(astra_control_read) == enabled ]]
fixture_value=DISABLED; fixture_rc=0; [[ $(astra_control_read) == disabled ]]
fixture_rc=1; [[ $(astra_control_read) == disabled ]]
fixture_value=enabled; fixture_rc=0; [[ $(astra_control_read) == enabled ]]
fixture_value=$'ENABLED\r'; [[ $(astra_control_read) == enabled ]]
fixture_value=ENABLED; fixture_rc=2; expect_fail astra_control_read >/dev/null
fixture_value=UNKNOWN; fixture_rc=0; expect_fail astra_control_read >/dev/null
fixture_value=''; expect_fail astra_control_read >/dev/null
fixture_value=DISABLED; fixture_rc=2; expect_fail astra_control_read >/dev/null
astra_cmd=ahat_fixture_nonexistent; [[ $(astra_control_read) == 'утилита отсутствует' ]]
# Valid module lists, no duplicate, malformed or unknown module before apply.
module_selection_validate 'network time ssh password audit users access integrity kernel'
module_selection_validate 'access,network'
expect_fail module_selection_validate 'access,access'
expect_fail module_selection_validate 'password,unknown'
expect_fail module_selection_validate 'password,'
expect_fail module_selection_validate '../users'
expect_fail module_selection_validate 'password,,users'
# Integrity gate uses exact numeric context, not a substring or arbitrary elevated value.
integrity_level_is_high 63
integrity_level_is_high '0x3f'
expect_fail integrity_level_is_high 0
expect_fail integrity_level_is_high 3
expect_fail integrity_level_is_high '163'
expect_fail integrity_level_is_high 'unavailable'
# SKIP is unconfirmed, hence never returns code 0 for full conformity.
RESULT_COUNT=([PASS]=3); results_ok
RESULT_COUNT=([PASS]=3 [SKIP]=1); expect_fail results_ok
RESULT_COUNT=([PASS]=3 [ERROR]=1); expect_fail results_ok
RESULT_COUNT=([PASS]=3 [FAIL]=1); expect_fail results_ok
RESULT_COUNT=([PASS]=3 [REVIEW]=1); expect_fail results_ok
# Table 9 separates automatic NTP client enablement (ВРМ-02) from the
# organization-specific trusted source (ВРМ-01). Enabling the client must not
# invent or rewrite a server address.
timedatectl(){ printf '%s\n' "$*" >> "$work/trace"; }
POLICY_NTP_SERVER=''; NTP_SOURCE_REVIEWED=no
time_ntp_enable
[[ $(cat "$work/trace") == 'set-ntp true' ]]
# Test server SSH approval selection without reading/changing host configuration.
probe_reviewed(){ printf '%s\n' "$1" >> "$work/approvals"; }
log_warn(){ :; }
MODE=apply; ENABLE_SSH_APPLY=yes; VM_CONSOLE_CONFIRMED=yes; SSH_ALT_ADMIN_CONFIRMED=no
POLICY_SSH_ADMIN=admin
ssh_admin_confirmed(){ return 0; } # local console/admin recovery is the project's PD-03 gate
ssh_rule SSH-05 server MaxAuthTries 4
ssh_rule SSH-09 client ServerAliveInterval 15
[[ $(cat "$work/approvals") == $'yes\nyes' ]]
echo 'OK: RC2 status regression, selection validation, integrity gate, exit semantics, NTP/SSH policy (mocked)'
