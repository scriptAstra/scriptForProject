astra_control_read() {
    local value rc=0 verb
    command -v "$astra_cmd" >/dev/null || { echo 'утилита отсутствует'; return; }
    # MIC/MAC expose their state through `status` (ACTIVE/INACTIVE), while
    # astra-safepolicy controls such as astra-ufw-control use `is-enabled`
    # (enabled/disabled). Do not send one verb to every Astra utility.
    case $astra_cmd in
        astra-mic-control|astra-mac-control) verb=status ;;
        *) verb=is-enabled ;;
    esac
    local raw
    raw=$(LC_ALL=C "$astra_cmd" "$verb" 2>/dev/null) || rc=$?
    value=$(awk 'NF {v=$NF} END {print tolower(v)}' <<< "$raw")
    value=${value//$'\r'/}
    case $value in
        active|enabled|on|1|включен|включена|включено)
            (( rc == 0 )) || return 1
            printf '%s\n' enabled
            ;;
        inactive|disabled|off|0|неактивно|выключен|выключена|выключено)
            (( rc == 0 || rc == 1 )) || return 1
            printf '%s\n' disabled
            ;;
        *) return 1 ;;
    esac
}
astra_control_apply() {
    [[ -f /etc/astra_version ]] || return 1
    command -v "$astra_cmd" >/dev/null || return 1
    if [[ $astra_cmd == astra-console-lock ]]; then
        [[ -n ${POLICY_ADMIN_USER:-} && ${VM_CONSOLE_CONFIRMED:-no} == yes ]] || return 1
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
        probe "$id" "$astra_cmd" "$astra_target" astra_control_read 'Штатная утилита Astra SE: MIC/MAC проверяются через status, остальные controls — через is-enabled; нужна отдельная функциональная проверка на целевом стенде.'
    else
        probe_reviewed "$approval" "$id" "$astra_cmd" "$astra_target" astra_control_read astra_control_apply 'Штатная утилита Astra SE; применить только после проверки влияния и доступа к консоли. Проверить работу механизма после требуемой перезагрузки.' auto
    fi
}
