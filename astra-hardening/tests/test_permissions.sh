#!/usr/bin/env bash
# Symlink-aware permission checks; all changes are confined to a temporary fixture.
set -euo pipefail
BASE_DIR=$(cd "$(dirname "$0")/.." && pwd)
source "$BASE_DIR/lib/common.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
log_warn(){ printf 'WARN %s\n' "$*" >>"$work/log"; }
log_info(){ printf 'INFO %s\n' "$*" >>"$work/log"; }
log_error(){ printf 'ERROR %s\n' "$*" >>"$work/log"; }
backup_metadata(){ printf '%s\n' "$1" >>"$work/backups"; }
fixture_list(){ printf '%s\n' "$work/link"; }
printf 'fixture\n' >"$work/target"
chmod 666 "$work/target"
ln -s target "$work/link"
# Check follows the link and identifies the target's unsafe mode.
if perm_check 002 fixture_list; then
  echo 'FAIL: expected other-write discrepancy through symlink' >&2; exit 1
fi
grep -q 'права 666' "$work/log"
[[ $(perm_report 002 fixture_list) == *'mode=666'* ]]
# Apply changes only the resolved target, preserving the link itself.
perm_apply 002 fixture_list
[[ $(stat -c %a "$work/target") == 664 ]]
[[ -L $work/link ]]
perm_check 002 fixture_list
[[ $(perm_report 002 fixture_list) == 'нарушений нет' ]]
# A broken link must be reported and must not be modified.
rm "$work/link"
ln -s missing "$work/link"
if perm_check 002 fixture_list; then
  echo 'FAIL: expected broken-link diagnostic' >&2; exit 1
fi
grep -q 'битая или недоступная символьная ссылка' "$work/log"
[[ $(perm_report 002 fixture_list) == *'цель ссылки не разрешена'* ]]
echo 'OK: permission checks safely resolve symlinks and reject broken links'
