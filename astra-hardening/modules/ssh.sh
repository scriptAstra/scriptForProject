ssh_bin() {
    if command -v sshd >/dev/null 2>&1; then command -v sshd
    elif [[ -x /usr/sbin/sshd ]]; then printf '/usr/sbin/sshd\n'
    else return 1; fi
}
ssh_installed() { [[ -f /etc/ssh/sshd_config ]] && ssh_bin >/dev/null; }
ssh_setting_read() {
    local out bin val
    if [[ $ssh_kind == server ]]; then
        bin=$(ssh_bin) || return 1
        out=$("$bin" -T 2>/dev/null) || return 1
    else
        out=$(ssh -G -F /etc/ssh/ssh_config localhost 2>/dev/null) || return 1
    fi
    val=$(awk -v k="${ssh_key,,}" 'tolower($1)==k {$1=""; sub(/^ /, ""); print}' <<< "$out")
    if [[ ${ssh_key,,} == allowusers ]]; then val=$(tr ' ' '\n' <<< "$val" | sed '/^$/d' | LC_ALL=C sort | paste -sd ' '); else val=$(paste -sd ' ' <<< "$val"); fi
    [[ -n $val ]] && printf '%s\n' "$val" || echo absent
}
ssh_admin_confirmed() {
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes && ${SSH_ALT_ADMIN_CONFIRMED:-no} == yes ]] || return 1
    [[ -n ${POLICY_SSH_ADMIN:-} && $POLICY_SSH_ADMIN != root ]] || return 1
    valid_local_name "$POLICY_SSH_ADMIN" || return 1
    id -nG "$POLICY_SSH_ADMIN" 2>/dev/null | tr ' ' '\n' | grep -Eq '^(astra-admin|sudo)$'
}
ssh_setting_apply() {
    local cfg bin tmp u svc
    if [[ $ssh_kind == server ]]; then
        ssh_admin_confirmed || { log_error 'SSH: альтернативный администратор не подтверждён'; return 1; }
        cfg=/etc/ssh/sshd_config; bin=$(ssh_bin) || return 1
        if [[ $ssh_key == Port ]]; then
            [[ ${FIREWALL_RULES_REVIEWED:-no} == yes && $ssh_target =~ ^[0-9]+$ && $ssh_target -ge 1024 && $ssh_target -le 65535 ]] || return 1
        elif [[ $ssh_key == AllowUsers ]]; then
            [[ " $ssh_target " == *" $POLICY_SSH_ADMIN "* && " $ssh_target " != *' root '* ]] || return 1
            for u in $ssh_target; do valid_local_name "$u" && getent passwd "$u" >/dev/null || return 1; done
        fi
    else cfg=/etc/ssh/ssh_config; bin=$(command -v ssh) || return 1; fi
    [[ -f $cfg && ! -L $cfg ]] || return 1
    backup_file "$cfg" || return 1
    tmp=$(mktemp /etc/ssh/.ahat-ssh-XXXXXXXX) || return 1
    cp -a -- "$cfg" "$tmp" || { rm -f -- "$tmp"; return 1; }
    if ! policy_tool ssh-apply "$cfg" "$ssh_kind" "$bin" "$ssh_key=$ssh_target" >>"$LOG_FILE" 2>&1; then
        rm -f -- "$tmp"; return 1
    fi
    if [[ $ssh_kind == server ]]; then
        for svc in ssh.service sshd.service; do
            if systemctl is-active --quiet "$svc"; then
                if ! systemctl reload "$svc" >>"$LOG_FILE" 2>&1; then
                    mv -f -- "$tmp" "$cfg" || { log_error "не удалось восстановить $cfg из $tmp"; return 1; }
                    systemctl reload "$svc" >>"$LOG_FILE" 2>&1 || log_error 'Не подтверждено перечитывание восстановленной конфигурации SSH'
                    return 1
                fi
                break
            fi
        done
    fi
    rm -f -- "$tmp"
}
ssh_rule() {
    local id=$1 ssh_kind=$2 ssh_key=$3 ssh_target=$4
    local approval=${ENABLE_SSH_APPLY:-no} u
    if [[ $MODE == apply && $ssh_kind == server ]]; then
        if ! ssh_admin_confirmed; then approval=no; log_warn "[$id] альтернативный административный вход не подтверждён"
        elif [[ $ssh_key == Port && ${FIREWALL_RULES_REVIEWED:-no} != yes ]]; then approval=no; log_warn "[$id] новый порт не согласован с межсетевым экраном"
        elif [[ $ssh_key == AllowUsers ]]; then
            if [[ " $ssh_target " != *" $POLICY_SSH_ADMIN "* || " $ssh_target " == *' root '* ]]; then approval=no; fi
            for u in $ssh_target; do valid_local_name "$u" && getent passwd "$u" >/dev/null || approval=no; done
        fi
    fi
    probe_reviewed "$approval" "$id" "SSH $ssh_key" "$ssh_target" ssh_setting_read ssh_setting_apply 'Проверка sshd -T/ssh -G, затем отдельная проверка рабочего сеанса. Требуются согласованный список и консоль; конфликт Include/Match не исправляется автоматически.' auto
}
ssh_protocol_read() {
    local out
    out=$(ssh -V 2>&1) || return 1
    [[ $out =~ OpenSSH_([0-9]+)\. ]] || return 1
    # OpenSSH 7.6 and later removed SSH protocol 1 support.
    if (( BASH_REMATCH[1] >= 8 )); then echo 'только SSH2'; else echo "$out"; fi
}
module_ssh_run() {
    if ssh_installed; then
        ssh_rule '2.1.2' server PermitRootLogin no
        ssh_rule 'SSH-02' server Port "${POLICY_SSH_PORT:-2222}"
        if (( ${#POLICY_SSH_USERS[@]} )); then
            ssh_rule 'SSH-03' server AllowUsers "$(printf '%s\n' "${POLICY_SSH_USERS[@]}" | LC_ALL=C sort -u | paste -sd ' ')"
        else req_skip 'SSH-03' 'AllowUsers' 'POLICY_SSH_USERS не задан'; fi
        ssh_rule 'SSH-04' server PermitEmptyPasswords no
        ssh_rule 'SSH-05' server MaxAuthTries 4
        ssh_rule 'SSH-06' server LoginGraceTime 60
        ssh_rule 'SSH-07a' server ClientAliveInterval 300
        # Standard SSH-07 contradicts OpenSSH semantics: 0 disables disconnect.
        local ssh_kind=server ssh_key=ClientAliveCountMax
        result_add 'SSH-07b' FAIL 'Конфликт стандарта: ClientAliveCountMax 0 не обеспечивает разрыв' 'ClientAliveCountMax' 'согласованный ненулевой порог / исправленный стандарт' "$(ssh_setting_read || echo 'не удалось считать')" 'Согласовать требование с заказчиком: 0 отключает разрыв неотвечающего соединения. Не менять автоматически на небезопасное значение.'
    else
        req_skip '2.1.2' 'Запрещён вход root по SSH' 'sshd не установлен'
        req_skip 'SSH-02–07' 'Серверные параметры SSH' 'sshd не установлен'
    fi
    if command -v ssh >/dev/null; then
        probe 'SSH-08' 'Поддерживаемый протокол OpenSSH' 'только SSH2' ssh_protocol_read 'Для старой версии проверить поддерживаемые протоколы; не добавлять устаревший Protocol без необходимости.'
        ssh_rule 'SSH-09' client ServerAliveInterval 15
        ssh_rule 'SSH-10' client ServerAliveCountMax 1
    else req_skip 'SSH-08–10' 'Клиент SSH' 'ssh не установлен'; fi
}
