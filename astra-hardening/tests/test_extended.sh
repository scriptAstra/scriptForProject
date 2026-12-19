#!/usr/bin/env bash
set -euo pipefail
BASE_DIR=$(cd "$(dirname "$0")/.." && pwd)
source "$BASE_DIR/lib/common.sh"
source "$BASE_DIR/lib/checker.sh"
source "$BASE_DIR/lib/probe.sh"
source "$BASE_DIR/modules/users.sh"
source "$BASE_DIR/modules/kernel.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export LOG_FILE="$work/log"
log_info(){ :; }; log_warn(){ :; }; log_error(){ :; }
result_add(){ printf '%s\t%s\n' "$1" "$2" >> "$work/results"; }
# Approval gate: no applier may run without both flags.
read_value(){ cat "$work/value"; }
apply_value(){ echo yes > "$work/value"; }
MODE=apply
VM_CONSOLE_CONFIRMED=no
echo no > "$work/value"
probe_reviewed yes TEST 'fixture' yes read_value apply_value advice auto || true
[[ $(cat "$work/value") == no ]]
grep -qx $'TEST\tFAIL' "$work/results"
VM_CONSOLE_CONFIRMED=yes
probe_reviewed yes TEST 'fixture' yes read_value apply_value advice auto
[[ $(cat "$work/value") == yes ]]
grep -qx $'TEST\tFIXED' "$work/results"
# Runtime GRUB matching must reject duplicate/conflicting tokens.
cmdline_exact 'quiet mitigations=auto' 'mitigations=auto'
! cmdline_exact 'mitigations=auto mitigations=off' 'mitigations=auto'
! cmdline_exact 'debugfs=no-mount' 'debugfs=off'
# Provisioning test: mock every OS-mutating command. No host files are touched.
(
    u=ahat_fixture_dont_exist
    [[ ! -e /home/$u && ! -L /home/$u ]]
    getent(){ return 2; }
    managed_account_backup(){ echo backup >> "$work/trace"; }
    backup_metadata(){ printf 'metadata %s\n' "$*" >> "$work/trace"; }
    useradd(){ printf 'useradd %s\n' "$*" >> "$work/trace"; }
    chmod(){ printf 'chmod %s\n' "$*" >> "$work/trace"; }
    chage(){ printf 'chage %s\n' "$*" >> "$work/trace"; }
    awk(){ printf 'yes\n'; }
    managed_account_apply "$u"
    grep -Fxq "useradd --create-home --user-group --home-dir /home/$u --shell /bin/bash --password ! $u" "$work/trace"
    grep -Fxq "chmod 0700 -- /home/$u" "$work/trace"
    grep -Fxq "chage -m 1 -M 90 -W 7 -I 30 $u" "$work/trace"
    ! managed_account_apply root
    ! managed_account_apply 'bad;name'
)
echo 'OK: approval gates, GRUB runtime match, locked account provisioning (mocked)'
