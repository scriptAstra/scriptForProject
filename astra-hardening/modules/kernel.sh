GRUB_DIRTY=0

grub_cmdline_get() {
    [[ -r $GRUB_FILE ]] || return 1
    sed -nE 's/^GRUB_CMDLINE_LINUX_DEFAULT="(.*)"[[:space:]]*$/\1/p' "$GRUB_FILE"
}

cmdline_exact() {
    local line=$1 expected=$2 token key=${2%%=*} found=0 exact=0
    for token in $line; do
        [[ ${token%%=*} == "$key" ]] || continue
        ((found+=1)); [[ $token == "$expected" ]] && ((exact+=1))
    done
    [[ $found == 1 && $exact == 1 ]]
}
grub_param_present() {
    cmdline_exact "$(grub_cmdline_get)" "$1"
}

grub_param_set() {
    [[ -f $GRUB_FILE && ! -L $GRUB_FILE ]] || return 1
    policy_tool grub-apply "$GRUB_FILE" "$1" >>"$LOG_FILE" 2>&1
}

kernel_boot_check() {
    cmdline_exact "$(cat /proc/cmdline)" "$1"
}

kernel_boot_apply() {
    backup_file "$GRUB_FILE" || return 1
    grub_param_set "$1" && GRUB_DIRTY=1
}

kernel_finalize() {
    (( GRUB_DIRTY )) || return 0
    if update-grub >>"$LOG_FILE" 2>&1; then
        log_warn "конфигурация GRUB обновлена, требуется перезагрузка"
    else
        log_error "update-grub завершился с ошибкой"
        result_add GRUB ERROR "update-grub завершился с ошибкой"
        if [[ -f $BACKUP_ROOT/$RUN_ID/${GRUB_FILE#/} ]]; then
            cp -a -- "$BACKUP_ROOT/$RUN_ID/${GRUB_FILE#/}" "$GRUB_FILE" && update-grub >>"$LOG_FILE" 2>&1 || log_error 'Восстановление GRUB не подтверждено; не перезагружать до ручной проверки.'
        fi
        return 1
    fi
}

module_kernel_run() {
    local line id key val flags
    for line in "${SYSCTL_REQS[@]}"; do
        IFS='|' read -r id key val flags <<<"$line"
        req_gate "$id" "sysctl $key" "${flags//risky/}" || continue
        if [[ ! -e /proc/sys/${key//.//} ]]; then
            req_skip "$id" "sysctl $key" "параметр отсутствует в ядре"
            continue
        fi
        local approval=yes
        [[ $flags == *risky* || $key == kernel.kexec_load_disabled ]] && approval=${ENABLE_RISKY:-no}
        req_reviewed "$approval" "$id" "sysctl $key $val" \
            "kernel_sysctl_check $key $val" "kernel_sysctl_apply $key $val" \
            "$key" "$val" "sysctl -n $key" "Сверьте активное значение sysctl и переопределения в конфигурации sysctl: $key (эталон: $val)."
    done

    for line in "${BOOT_REQS[@]}"; do
        IFS='|' read -r id key flags <<<"$line"
        req_gate "$id" "boot $key" "$flags" || continue
        local active
        if kernel_boot_check "$key"; then
            result_add "$id" PASS "параметр загрузки $key" /proc/cmdline "$key" "$key" 'Активный параметр ядра соответствует.'
        elif [[ $MODE == apply && ${ENABLE_BOOT_APPLY:-no} == yes && ${VM_CONSOLE_CONFIRMED:-no} == yes ]]; then
            if grub_param_present "$key" || kernel_boot_apply "$key"; then
                result_add "$id" FAIL "параметр загрузки $key (требуется перезагрузка)" /proc/cmdline "$key" 'не активирован' 'Проверить успешный update-grub и после согласованной перезагрузки повторить аудит.'
            else result_add "$id" ERROR "параметр загрузки $key" /proc/cmdline "$key" 'не активирован' 'Проверить конфигурацию GRUB и журнал.'; fi
        else
            result_add "$id" FAIL "параметр загрузки $key" /proc/cmdline "$key" 'не активирован' 'Изменение только с ENABLE_BOOT_APPLY=yes и подтверждённой консолью; затем перезагрузка и повторный аудит.'
        fi
    done

    probe 'УСТ-07' 'GRUB_DISABLE_RECOVERY в конфигурации' true kernel_recovery_read 'Согласовать отключение восстановления и альтернативный доступ; проверить сгенерированный GRUB и перезагрузку.'
    [[ $MODE == apply ]] && kernel_finalize
}

kernel_recovery_read() {
    [[ -r $GRUB_FILE ]] || return 1
    local out
    out=$(sed -nE 's/^[[:space:]]*GRUB_DISABLE_RECOVERY=["'"'"']?([^"'"'"'[:space:]]+)["'"'"']?[[:space:]]*$/\1/p' "$GRUB_FILE")
    [[ -n $out ]] && printf '%s\n' "$out" || echo absent
}
