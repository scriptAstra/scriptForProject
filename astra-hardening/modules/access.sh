SUDO_DROPIN=/etc/sudoers.d/90-astra-hardening

access_su_check() {
    [[ $(policy_tool su-read /etc/pam.d/su) == yes ]] && wheel_has_members
}

access_su_apply() {
    if ! wheel_has_members; then
        log_error "в группе wheel нет подтверждённых пользователей кроме root, изменение отменено"
        return 1
    fi
    [[ ${SSH_ALT_ADMIN_CONFIRMED:-no} == yes ]] || return 1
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

    if (( ${#SUDO_RULES[@]} )); then
        req_reviewed "${ENABLE_SUDO_POLICY_APPLY:-no}" "2.2.2" "Правила sudo соответствуют эталону" access_sudo_check access_sudo_apply
    else
        req_skip "2.2.2" "Ограничение sudo" "SUDO_RULES не задан"
    fi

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
        req_skip "2.3.9(б)" "Лишние SUID/SGID" "белый список пуст"
    fi

    astra_rule readonly 'ЗАЩ-01' astra-mic-control enabled
    astra_rule readonly 'ЗАЩ-03' astra-mac-control enabled
    probe 'ЗАЩ-02' 'Активный max_ilev' 63 access_max_ilev_read 'Проверить GRUB и повторный запуск; не менять уровни целостности пользователей автоматически.'
    probe 'ЗАЩ-04' 'Конфигурация ЗПС DIGSIG_ELF_MODE' 1 access_digsig_read 'Проверить подписи ПО и фактическую работу ЗПС; правка initramfs требует отдельного испытания.'
    local item id cmd
    for item in 'ЗАЩ-05|astra-sumac-lock' 'ЗАЩ-06|astra-mount-lock' 'ЗАЩ-07|astra-format-lock' 'ЗАЩ-08|astra-console-lock' 'ЗАЩ-09|astra-macros-lock' 'ЗАЩ-10|astra-ulimits-control' 'ЗАЩ-11|astra-lkrg-control' 'ЗАЩ-14|astra-swapwiper-control'; do
        IFS='|' read -r id cmd <<< "$item"
        astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" "$id" "$cmd" enabled
    done
    astra_rule "${ENABLE_SUDO_POLICY_APPLY:-no}" 'УЗ-05' astra-sudo-control enabled
    astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'УЗ-08' astra-autologin-control disabled
    astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'УЗ-16' astra-shutdown-lock enabled
    astra_rule "${ENABLE_BOOT_APPLY:-no}" 'УСТ-06' astra-nobootmenu-control enabled
    probe 'ЗАЩ-13' 'Параметр secdelrnd для отдельного /home' yes access_secdel_read 'Проверить тип ФС и носителя, штатную настройку гарантированного удаления; на SSD гарантия ограничена.'
    probe 'УЗ-06' 'Явные NOPASSWD в локальных sudoers' none access_nopasswd_read 'Проверить все Include, LDAP и эффективные правила; удалить через visudo только после согласования.'
    probe_reviewed "${ENABLE_SESSION_POLICY_APPLY:-no}" 'УЗ-12' 'Ограничение maxlogins' 1 access_maxlogins_read access_maxlogins_apply 'Только после проверки pam_limits, limits.d и альтернативного доступа. Требуется новая тестовая сессия.' auto
    probe_reviewed "${ENABLE_SESSION_POLICY_APPLY:-no}" 'УЗ-14' 'TMOUT в системном bashrc' 300 access_tmout_read access_tmout_apply 'Подтвердить действующий тайм-аут в новой сессии; конфликтующие настройки не меняются.' auto
    probe 'УЗ-15' 'LockerShowUsername в системной теме Fly' false access_locker_read 'Проверить активную тему и пользовательские переопределения; не переписывать файлы пользовательских сессий автоматически.'
    req_skip 'ЗАЩ-12' 'Установка ПО только администраторами' 'PolicyKit/Fly — ручная проверка согласно стандарту'

}

access_max_ilev_read() { awk '{for(i=1;i<=NF;i++) if($i ~ /^max_ilev=/){sub(/^max_ilev=/,"",$i); print $i; n++}} END{if(!n) print "absent"}' /proc/cmdline | paste -sd ' '; }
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
    awk '$1=="*" && $2=="hard" && $3=="maxlogins" {print $4; n++} END{if(!n)print "absent"}' /etc/security/limits.conf | paste -sd ' '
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

access_locker_read() {
    local f=/usr/share/fly-wm/theme/default.themerc
    [[ -r $f ]] || { echo 'системная тема отсутствует'; return; }
    policy_tool kv-read "$f" LockerShowUsername
}
