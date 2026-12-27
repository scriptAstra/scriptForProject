SUDO_DROPIN=/etc/sudoers.d/90-astra-hardening

access_su_check() {
    getent group wheel >/dev/null && [[ $(policy_tool su-read /etc/pam.d/su) == yes ]]
}

access_su_apply() {
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes ]] || return 1
    getent group wheel >/dev/null || groupadd wheel || return 1
    backup_file /etc/pam.d/su || return 1
    policy_tool su-apply /etc/pam.d/su >>"$LOG_FILE" 2>&1
}

access_sudo_render() {
    printf '%s\n' "${SUDO_RULES[@]}"
}

access_sudo_check() {
    [[ -f $SUDO_DROPIN ]] && diff -q <(access_sudo_render) "$SUDO_DROPIN" >/dev/null
}

access_sudo_apply() {
    local tmp
    tmp=$(mktemp) || return 1
    access_sudo_render >"$tmp"
    if grep -Eq "NOPASSWD[[:space:]]*:" "$tmp"; then rm -f "$tmp"; log_error "NOPASSWD противоречит стандарту"; return 1; fi
    if ! visudo -cf "$tmp" >/dev/null; then
        log_error "visudo: некорректные SUDO_RULES"
        rm -f "$tmp"
        return 1
    fi
    backup_file "$SUDO_DROPIN" || { rm -f "$tmp"; return 1; }
    if ! install -m 0440 -o root -g root "$tmp" "$SUDO_DROPIN" || ! visudo -c >>"$LOG_FILE" 2>&1; then
        if [[ -f $BACKUP_ROOT/$RUN_ID/${SUDO_DROPIN#/} ]]; then
            cp -a -- "$BACKUP_ROOT/$RUN_ID/${SUDO_DROPIN#/}" "$SUDO_DROPIN" || log_error 'восстановление sudoers не выполнено'
        else rm -f -- "$SUDO_DROPIN"; fi
        rm -f "$tmp"
        return 1
    fi
    rm -f "$tmp"
}

list_sudo_binaries() {
    { cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null; } \
        | grep -vE '^[[:space:]]*(#|$)' \
        | grep -Eo '/[A-Za-z0-9._/+-]+' | sort -u \
        | while IFS= read -r p; do [[ -f $p ]] && printf '%s\n' "$p"; done
}

list_suid() {
    find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null
}

suid_whitelist_entries() {
    grep -vE '^[[:space:]]*(#|$)' "$SUID_WHITELIST" 2>/dev/null
}

list_suid_extra() {
    list_suid | grep -vxFf <(suid_whitelist_entries)
}

access_suid_extra_check() {
    local f rc=0
    while IFS= read -r f; do
        log_warn "лишний SUID/SGID: $f"
        rc=1
    done < <(list_suid_extra)
    return $rc
}

access_suid_extra_apply() {
    local f rc=0
    while IFS= read -r f; do
        backup_metadata "$f" || { rc=1; continue; }
        if chmod ug-s -- "$f"; then
            log_info "сняты SUID/SGID: $f"
        else
            log_error "не удалось снять SUID/SGID: $f"
            rc=1
        fi
    done < <(list_suid_extra)
    return $rc
}

module_access_run() {
    req_reviewed "${ENABLE_SUDO_POLICY_APPLY:-no}" "2.2.1(а)" "su ограничен группой wheel (pam_wheel use_uid)" \
        access_su_check access_su_apply

    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.4(а)" "Файлы, запускаемые через sudo: владелец не обычный пользователь" \
        "owner_check list_sudo_binaries" "owner_apply list_sudo_binaries"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.4(б)" "Файлы, запускаемые через sudo: go-w" \
        "perm_check 022 list_sudo_binaries" "perm_apply 022 list_sudo_binaries"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.9(а)" "SUID/SGID-программы: go-w" \
        "perm_check 022 list_suid" "perm_apply 022 list_suid"

    if [[ -n $(suid_whitelist_entries) ]]; then
        req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.9(б)" "Нет SUID/SGID-программ вне белого списка" \
            access_suid_extra_check access_suid_extra_apply
    else
        result_add "2.3.9(б)" REVIEW "Белый список SUID/SGID не задан" "$SUID_WHITELIST" "перечень эталонной ВС" "не задан" "Сверить список SUID/SGID с чистым эталонным образом и заполнить config/suid.whitelist; не снимать биты автоматически."
    fi

    astra_rule readonly 'ЗАЩ-01' astra-mic-control enabled
    astra_rule readonly 'ЗАЩ-03' astra-mac-control enabled
    probe 'ЗАЩ-02' 'Активный уровень целостности PARSEC' 63 access_max_ilev_read 'Значение читается штатной утилитой pdp-id; не подменять проверку чтением /proc/cmdline.'
    local digsig_state
    digsig_state=$(access_digsig_read 2>/dev/null || echo неизвестно)
    if [[ $digsig_state == 1 ]]; then
        result_add 'ЗАЩ-04' PASS 'Конфигурация ЗПС DIGSIG_ELF_MODE' '/etc/digsig/digsig_initramfs.conf' '1' "$digsig_state" 'Конфигурационное значение соответствует; отдельно проверить подписи ПО и initramfs.'
    else
        result_add 'ЗАЩ-04' REVIEW 'ЗПС DIGSIG_ELF_MODE требует проверки подписей ПО' '/etc/digsig/digsig_initramfs.conf' '1' "$digsig_state" 'Перед включением проверить подписи всех исполняемых файлов/библиотек и тест загрузки; изменение может блокировать неподписанное ПО.'
    fi
    local item id cmd
    for item in 'ЗАЩ-05|astra-sumac-lock' 'ЗАЩ-06|astra-mount-lock' 'ЗАЩ-07|astra-format-lock' 'ЗАЩ-08|astra-console-lock' 'ЗАЩ-09|astra-macros-lock' 'ЗАЩ-10|astra-ulimits-control' 'ЗАЩ-11|astra-lkrg-control' 'ЗАЩ-14|astra-swapwiper-control'; do
        IFS='|' read -r id cmd <<< "$item"
        astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" "$id" "$cmd" enabled
    done
    astra_rule "${ENABLE_SUDO_POLICY_APPLY:-no}" 'УЗ-05' astra-sudo-control enabled
    astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'УЗ-08' astra-autologin-control disabled
    astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'УЗ-16' astra-shutdown-lock enabled
    astra_rule "${ENABLE_BOOT_APPLY:-no}" 'УСТ-06' astra-nobootmenu-control enabled
    local home_opts
    home_opts=$(findmnt -rn --mountpoint /home -o OPTIONS 2>/dev/null || true)
    if [[ -z $home_opts ]]; then
        result_add 'ЗАЩ-13' REVIEW 'Для /home не выделена отдельная ФС' '/home' 'параметр монтирования secdelrnd' 'нет отдельной ФС' 'Проверить разметку по таблице 14; secdelrnd применим только к отдельной ФС /home и не гарантирует удаление на SSD.'
    else
        local secdel_state
        secdel_state=$(access_secdel_read 2>/dev/null || echo неизвестно)
        if [[ $secdel_state == yes ]]; then
            result_add 'ЗАЩ-13' PASS 'Параметр secdelrnd для отдельного /home' '/home' 'secdelrnd' "$secdel_state" 'Проверить тип ФС и носителя; на SSD гарантия ограничена.'
        else
            result_add 'ЗАЩ-13' REVIEW 'Параметр secdelrnd для отдельного /home' '/home' 'secdelrnd' "$secdel_state" 'Изменение опций монтирования требует ручной проверки типа ФС/носителя и согласованного remount.'
        fi
    fi
    probe 'УЗ-06' 'Явные NOPASSWD в локальных sudoers' none access_nopasswd_read 'Проверить все Include, LDAP и эффективные правила; удалить через visudo только после согласования.'
    probe_reviewed "${ENABLE_SESSION_POLICY_APPLY:-no}" 'УЗ-12' 'Ограничение maxlogins' 1 access_maxlogins_read access_maxlogins_apply 'Только после проверки pam_limits, limits.d и альтернативного доступа. Требуется новая тестовая сессия.' auto
    probe_reviewed "${ENABLE_SESSION_POLICY_APPLY:-no}" 'УЗ-14' 'TMOUT в системном bashrc' 300 access_tmout_read access_tmout_apply 'Подтвердить действующий тайм-аут в новой сессии; конфликтующие настройки не меняются.' auto
    probe_reviewed "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'УЗ-15' 'LockerShowUsername в системной теме Fly' false access_locker_read access_locker_apply 'Таблица 12: системная тема Fly; проверить также пользовательские переопределения после выхода/входа.' auto
    result_add 'ЗАЩ-12' REVIEW 'Ручная проверка PolicyKit/Fly: установка ПО только администраторами' 'PolicyKit / Synaptic' 'pkexec synaptic разрешён только администраторам' 'требуется проверка' 'Проверить правила PolicyKit штатными средствами Fly; требование таблицы 14 отнесено к ручной настройке.'
    result_add 'УЗ-07' REVIEW 'Запрет входа в систему без пароля' 'fly-admin-dm / fly-dmrc' 'опция «Разрешить вход без пароля» выключена' 'ручная проверка' 'Проверить настройку в fly-admin-dm: Система → Вход в систему → Дополнительно.'
    result_add 'УЗ-09' REVIEW 'Скрытие списка пользователей на экране входа' 'fly-admin-dm / fly-dmrc' 'список, автодополнение и автовыбор отключены' 'ручная проверка' 'Проверить три опции в fly-admin-dm согласно таблице 12.'
    result_add 'УЗ-10' REVIEW 'Запрет удалённых графических сессий' 'fly-admin-dm / fly-dmrc' 'опция «Разрешить удалённые сессии» выключена' 'ручная проверка' 'Проверить fly-admin-dm: Система → Вход в систему → Дополнительно.'
    result_add 'УЗ-11' REVIEW 'Запрет графического входа root' 'fly-admin-dm' 'опция входа администратору root выключена' 'ручная проверка' 'Проверить настройки пользователей в fly-admin-dm.'
    result_add 'УЗ-13' REVIEW 'Блокировка экрана при бездействии' '/usr/share/fly-wm/theme/default.themerc' 'ScreenSaverDelay=300' 'ручная проверка' 'Проверить через fly-admin-theme: Рабочий стол → Оформление Fly → Блокировка.'
    result_add 'УЗ-17' REVIEW 'Блокировка неиспользуемых учётных записей' 'fly-admin-smc' '45 дней' 'ручная проверка' 'Проверить Политики учётной записи → Блокировка → Период неактивности.'

}

access_max_ilev_read() {
    local value
    command -v pdp-id >/dev/null 2>&1 || return 1
    value=$(LC_ALL=C pdp-id -i 2>/dev/null) || value=''
    if [[ $value =~ ^[[:space:]]*([0-9]+)[[:space:]]*$ ]]; then printf '%s\n' "${BASH_REMATCH[1]}"; return; fi
    value=$(LC_ALL=C pdp-id --ilevel 2>/dev/null) || return 1
    if [[ $value =~ ([0-9]+) ]]; then printf '%s\n' "${BASH_REMATCH[1]}"; else return 1; fi
}
access_digsig_read() { policy_tool kv-read /etc/digsig/digsig_initramfs.conf DIGSIG_ELF_MODE; }
access_secdel_read() {
    local opts
    opts=$(findmnt -rn --mountpoint /home -o OPTIONS) || { echo 'нет отдельной ФС'; return; }
    [[ ",$opts," == *,secdelrnd,* ]] && echo yes || echo no
}
access_nopasswd_read() {
    local f found=0
    for f in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f $f ]] || continue
        [[ -r $f ]] || return 1
        if grep -Ev '^[[:space:]]*#' "$f" | grep -Eq '(^|[[:space:],])NOPASSWD[[:space:]]*:'; then found=1; fi
    done
    (( found )) && echo present || echo none
}
access_maxlogins_read() {
    local f domain type item value extra
    local -a matches=()
    for f in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
        [[ -f $f && -r $f ]] || continue
        while read -r domain type item value extra; do
            [[ -n $domain && $domain != \#* && $item == maxlogins ]] || continue
            matches+=("$domain $type maxlogins $value")
        done < "$f"
    done
    if (( ${#matches[@]} == 0 )); then
        echo absent
    elif (( ${#matches[@]} == 1 )) && [[ ${matches[0]} == '* hard maxlogins 1' ]]; then
        echo 1
    else
        printf 'conflict: %s\n' "${matches[*]}"
    fi
}
access_tmout_read() {
    if grep -Eq '^[[:space:]]*declare[[:space:]]+-r[[:space:]]+TMOUT=300([[:space:]]|$)' /etc/bash.bashrc && grep -Eq '^[[:space:]]*export[[:space:]]+TMOUT([[:space:]]|$)' /etc/bash.bashrc; then echo 300; else echo 'не подтверждено'; fi
}

access_maxlogins_apply() {
    local f
    # Do not silently override per-user or per-group rules.
    for f in /etc/security/limits.d/*.conf; do
        [[ -f $f ]] || continue
        if grep -Ev '^[[:space:]]*#' "$f" | grep -qw maxlogins; then log_error "конфликтующая политика в $f"; return 1; fi
    done
    grep -Eq '^[[:space:]]*session[[:space:]]+(required|requisite)[[:space:]]+pam_limits[.]so' /etc/pam.d/common-session || return 1
    backup_file /etc/security/limits.conf || return 1
    policy_tool limits-apply /etc/security/limits.conf >>"$LOG_FILE" 2>&1
}
access_tmout_apply() {
    backup_file /etc/bash.bashrc || return 1
    policy_tool shell-block /etc/bash.bashrc tmout >>"$LOG_FILE" 2>&1
}

access_locker_files() {
    printf '%s\n' /usr/share/fly-wm/theme/default.themerc
    local h
    while IFS= read -r h; do
        [[ -n $h ]] && printf '%s\n' "$h/.fly/theme/current.themerc"
    done < <(list_homes)
    printf '%s\n' /root/.fly/theme/current.themerc
}
access_locker_read() {
    local f value bad=''
    while IFS= read -r f; do
        [[ -f $f && ! -L $f ]] || continue
        value=$(policy_tool kv-read "$f" LockerShowUsername 2>/dev/null || echo absent)
        [[ $value == false ]] || bad+="$f=$value; "
    done < <(access_locker_files)
    [[ -z $bad ]] && echo false || printf '%s\n' "$bad"
}

access_locker_apply() {
    local f
    while IFS= read -r f; do
        [[ -f $f && ! -L $f ]] || continue
        backup_file "$f" || return 1
        policy_tool kv-apply "$f" LockerShowUsername=false >>"$LOG_FILE" 2>&1 || return 1
    done < <(access_locker_files)
}
