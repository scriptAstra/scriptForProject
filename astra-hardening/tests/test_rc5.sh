#!/usr/bin/env bash
# RC5 regressions for report-driven behavior; no host configuration is modified.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
source "$ROOT/lib/common.sh"
source "$ROOT/modules/access.sh"

# PARSEC integrity is -i/--ilevel, while -l is confidentiality.
mkdir -p "$TMP/bin"
cat >"$TMP/bin/pdp-id" <<'MOCK'
#!/usr/bin/env bash
case ${1:-} in
  -l|--level) printf '0\n' ;;
  -i|--ilevel) printf '63\n' ;;
  *) exit 2 ;;
esac
MOCK
chmod +x "$TMP/bin/pdp-id"
PATH="$TMP/bin:$PATH"
export PATH
[[ $(access_max_ilev_read) == 63 ]]

# The report requires a wheel group and pam_wheel restriction, not an arbitrary
# non-root wheel member. A root-only wheel group is still a valid restricted state.
getent() {
  if [[ $1 == group && $2 == wheel ]]; then printf 'wheel:x:10:root\n'; return 0; fi
  command getent "$@"
}
policy_tool() { [[ $1 == su-read ]] && printf 'yes\n'; }
source "$ROOT/modules/access.sh"
access_su_check

# Resolve an existing astra-admin member; never create a user or grant membership.
getent() {
  if [[ $1 == group && $2 == astra-admin ]]; then printf 'astra-admin:x:1001:administrator\n'; return 0; fi
  if [[ $1 == group && $2 == wheel ]]; then printf 'wheel:x:10:root\n'; return 0; fi
  command getent "$@"
}
id() {
  if [[ $1 == -nG && $2 == administrator ]]; then printf 'administrator astra-admin\n'; return 0; fi
  command id "$@"
}
POLICY_ADMIN_USER=''; POLICY_SSH_ADMIN=''; POLICY_SSH_USERS=(); SUDO_USER=''
resolve_policy_admin
[[ $POLICY_ADMIN_USER == administrator && $POLICY_SSH_ADMIN == administrator ]]
[[ ${POLICY_SSH_USERS[*]} == administrator ]]
echo 'OK: RC5 PARSEC ilevel, wheel semantics and existing-admin resolution'
