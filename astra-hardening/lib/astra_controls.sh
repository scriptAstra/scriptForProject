astra_control_read() {
    local value rc=0
    command -v "$astra_cmd" >/dev/null || { echo 'утилита отсутствует'; return; }
    value=$(LC_ALL=C "$astra_cmd" is-enabled 2>/dev/null) || rc=$?
    # Target Astra 1.8.6 returned uppercase ENABLED/DISABLED on the VM.
    value=${value,,}
    value=${value//$'\r'/}
    case $value in
        enabled) (( rc == 0 )) || return 1; printf '%s\n' enabled;;
        disabled) (( rc == 0 || rc == 1 )) || return 1; printf '%s\n' disabled;;
        *) return 1;;
    esac
}
astra_control_apply() {
    [[ -f /etc/astra_version ]] || return 1
    command -v "$astra_cmd" >/dev/null || return 1
    if [[ $astra_cmd == astra-console-lock ]]; then
        [[ -n ${POLICY_ADMIN_USER:-} && ${SSH_ALT_ADMIN_CONFIRMED:-no} == yes ]] || return 1
        id -nG "$POLICY_ADMIN_USER" | tr ' ' '\n' | grep -qx astra-admin || return 1
        if getent group astra-console >/dev/null; then
            id -nG "$POLICY_ADMIN_USER" | tr ' ' '\n' | grep -qx astra-console || return 1
        fi
    fi
    case $astra_target in enabled) "$astra_cmd" enable >>"$LOG_FILE" 2>&1;; disabled) "$astra_cmd" disable >>"$LOG_FILE" 2>&1;; *) return 1;; esac
}
astra_rule() {
    local approval=$1 id=$2 astra_cmd=$3 astra_target=$4
    if [[ $approval == readonly ]]; then
        probe "$id" "$astra_cmd" "$astra_target" astra_control_read 'Штатная утилита Astra SE: состояние is-enabled; отдельная функциональная проверка на целевом стенде.'
    else
        probe_reviewed "$approval" "$id" "$astra_cmd" "$astra_target" astra_control_read astra_control_apply 'Штатная утилита Astra SE; применить только после проверки влияния и доступа к консоли. Проверить работу механизма после требуемой перезагрузки.' auto
    fi
}
