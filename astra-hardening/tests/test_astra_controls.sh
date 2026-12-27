#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
export MOCK_CONTROL_LOG="$TMP/control.log"
: >"$MOCK_CONTROL_LOG"
mkdir -p "$TMP/bin"

cat >"$TMP/bin/astra-mic-control" <<'MOCK'
#!/usr/bin/env bash
printf 'mic:%s\n' "$*" >>"$MOCK_CONTROL_LOG"
[[ ${1:-} == status ]] || exit 9
printf 'ACTIVE\n'
MOCK
cat >"$TMP/bin/astra-mac-control" <<'MOCK'
#!/usr/bin/env bash
printf 'mac:%s\n' "$*" >>"$MOCK_CONTROL_LOG"
[[ ${1:-} == status ]] || exit 9
printf 'INACTIVE\n'
exit 1
MOCK
cat >"$TMP/bin/astra-ufw-control" <<'MOCK'
#!/usr/bin/env bash
printf 'ufw:%s\n' "$*" >>"$MOCK_CONTROL_LOG"
case ${1:-} in
  is-enabled) printf '%s\n' "${MOCK_UFW_STATE:-enabled}" ;;
  enable) exit 0 ;;
  *) exit 9 ;;
esac
MOCK
cat >"$TMP/bin/ufw" <<'MOCK'
#!/usr/bin/env bash
printf 'raw-ufw:%s\n' "$*" >>"$MOCK_CONTROL_LOG"
exit 0
MOCK
cat >"$TMP/bin/auditctl" <<'MOCK'
#!/usr/bin/env bash
printf 'auditctl:%s\n' "$*" >>"$MOCK_CONTROL_LOG"
[[ "$*" == '--signal HUP' ]]
MOCK
chmod +x "$TMP/bin/"*
export PATH="$TMP/bin:$PATH"

# MIC/MAC use status and report ACTIVE/INACTIVE, not is-enabled.
source "$ROOT/lib/astra_controls.sh"
astra_cmd=astra-mic-control
[[ $(astra_control_read) == enabled ]]
astra_cmd=astra-mac-control
[[ $(astra_control_read) == disabled ]]
grep -qx 'mic:status' "$MOCK_CONTROL_LOG"
grep -qx 'mac:status' "$MOCK_CONTROL_LOG"
! grep -Eq 'mic:is-enabled|mac:is-enabled' "$MOCK_CONTROL_LOG"

# UFW uses the supported Astra wrapper's is-enabled/enable interface.
source "$ROOT/modules/network.sh"
[[ $(network_ufw_read) == active ]]
MOCK_UFW_STATE=disabled
export MOCK_UFW_STATE
[[ $(network_ufw_read) == inactive ]]
MOCK_UFW_STATE=enabled
export MOCK_UFW_STATE
ENABLE_FIREWALL_APPLY=yes
VM_CONSOLE_CONFIRMED=yes
FIREWALL_RULES_REVIEWED=yes
POLICY_FIREWALL_RULES=('22/tcp ALLOW IN Anywhere')
backup_file() { [[ $1 == /etc/ufw/user.rules || $1 == /etc/ufw/user6.rules ]]; }
LOG_FILE="$TMP/run.log"
network_ufw_apply
grep -qx 'ufw:enable' "$MOCK_CONTROL_LOG"
! grep -q 'raw-ufw:--force enable' "$MOCK_CONTROL_LOG"

# auditd config reload is sent through auditctl using HUP, not the rejected reload token.
source "$ROOT/modules/audit.sh"
auditd_reload_config
grep -qx 'auditctl:--signal HUP' "$MOCK_CONTROL_LOG"

echo 'OK: Astra MIC/MAC status, native UFW control and auditd reload adapters'
