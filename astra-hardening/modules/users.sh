users_wheel_check() {
    local u
    getent group wheel >/dev/null || return 1
    for u in root "${WHEEL_USERS[@]}"; do
        id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qx wheel || return 1
    done
}

users_wheel_apply() {
    local u
    backup_file /etc/group && backup_file /etc/gshadow || return 1
    getent group wheel >/dev/null || groupadd wheel || return 1
    for u in root "${WHEEL_USERS[@]}"; do
        usermod -aG wheel "$u" || return 1
    done
}

list_home_dotfiles() {
    local h n
    while IFS= read -r h; do
        for n in .bash_history .history .sh_history .bash_profile .bashrc .profile .bash_logout .rhosts; do
            [[ -e $h/$n ]] && printf '%s\n' "$h/$n"
        done
    done < <(list_homes)
}

module_users_run() {
    req_reviewed "${ENABLE_SUDO_POLICY_APPLY:-no}" "2.2.1(б)" "Группа wheel: root и разрешённые для su пользователи" \
        users_wheel_check users_wheel_apply
    req_reviewed "${ENABLE_PERMISSION_APPLY:-no}" "2.3.10" "Файлы истории и настроек оболочки, .rhosts: go-rwx" \
        "perm_check 077 list_home_dotfiles" "perm_apply 077 list_home_dotfiles" \
        'домашние файлы истории/оболочки' 'без прав group/other' "perm_report 077 list_home_dotfiles" \
        'Проверяются фактические цели ссылок; при применении меняются только метаданные целевого файла. Проверьте перечень перед массовым изменением.'
    req_reviewed "${ENABLE_PERMISSION_APPLY:-no}" "2.3.11" "Домашние каталоги: 700" \
        "perm_check 077 list_homes" "perm_apply 077 list_homes"
    managed_accounts_run
    probe_reviewed "${ENABLE_ROOT_LOCK_APPLY:-no}" 'УЗ-02' 'Пароль root заблокирован' locked users_root_state users_root_lock 'Только при подтверждённой локальной консоли (-C) и существующей УЗ astra-admin; не удалять пароль отдельно.' auto
    if [[ -n ${POLICY_ADMIN_USER:-} ]]; then
        probe 'УЗ-03' 'Администратор входит в astra-admin' yes users_admin_read 'Проверьте штатную административную УЗ и её мандатный контекст; автоматическое предоставление привилегий запрещено.'
    else result_add 'УЗ-03' REVIEW 'Административная УЗ не определена' 'astra-admin' 'существующий администратор состоит в astra-admin' 'не определено' 'Проверить состав группы astra-admin и указать существующую УЗ; программа не создаёт и не повышает привилегии.'; fi
}

# Provision explicitly listed local ordinary users; never set a password in an
# argument, file or log. A new account is locked until the admin sets a password.
managed_account_read() {
    local u=$1 row name uid gid home shell group age mode owner
    valid_local_name "$u" && [[ $u != root ]] || { echo 'invalid-name'; return; }
    row=$(awk -F: -v u="$u" '$1==u {print $1 ":" $3 ":" $4 ":" $6 ":" $7}' /etc/passwd)
    if [[ -z $row ]]; then
        if getent passwd "$u" >/dev/null; then echo 'external-account'; else echo absent; fi
        return
    fi
    IFS=: read -r name uid gid home shell <<< "$row"
    [[ $uid =~ ^[0-9]+$ && $uid -ge 1000 && $uid -lt 65534 ]] || { echo 'system-account'; return; }
    group=$(getent group "$gid" | cut -d: -f1)
    age=$(awk -F: -v u="$u" '$1==u {if($2=="") print "empty-password"; else print $4 ":" $5 ":" $6 ":" $7}' /etc/shadow) || return 1
    [[ -n $age ]] || return 1
    if [[ $home != /home/$u || $shell != /bin/bash || $group != "$u" || ! -d $home || -L $home ]]; then
        printf 'uid=%s; group=%s; home=%s; shell=%s; age=%s\n' "$uid" "$group" "$home" "$shell" "$age"
        return
    fi
    mode=$(stat -c '%a' "$home") || return 1
    owner=$(stat -c '%u:%g' "$home") || return 1
    # Extra groups are not granted/removed automatically. For a newly provisioned
    # ordinary user only the private primary group is expected.
    if [[ $mode == 700 && $owner == "$uid:$gid" && $age == "${POLICY_PASS_MIN_DAYS:-1}:${POLICY_PASS_MAX_DAYS:-90}:${POLICY_PASS_WARN_AGE:-7}:${POLICY_PASS_INACTIVE:-30}" && $(id -nG "$u") == "$u" ]]; then
        echo 'local; private-group; bash; home=700; aging=baseline; no-empty-password'
    else
        printf 'group=%s; groups=%s; home mode=%s owner=%s; aging=%s\n' "$group" "$(id -nG "$u")" "$mode" "$owner" "$age"
    fi
}
managed_account_backup() {
    local f
    for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/subuid /etc/subgid; do backup_file "$f" || return 1; done
}
managed_account_apply() {
    local u=$1 row uid gid home shell
    valid_local_name "$u" && [[ $u != root ]] || return 1
    if getent passwd "$u" >/dev/null; then
        [[ ${MANAGE_EXISTING_USERS:-no} == yes ]] || { log_warn "УЗ $u уже существует; изменение не разрешено"; return 1; }
        row=$(awk -F: -v u="$u" '$1==u {print $3 ":" $4 ":" $6 ":" $7}' /etc/passwd)
        IFS=: read -r uid gid home shell <<< "$row"
        [[ $uid =~ ^[0-9]+$ && $uid -ge 1000 && $uid -lt 65534 && $home == /home/$u && $shell == /bin/bash && -d $home && ! -L $home ]] || return 1
        [[ $(getent group "$gid" | cut -d: -f1) == "$u" && $(id -nG "$u") == "$u" ]] || { log_warn 'существующая УЗ не имеет ожидаемую частную группу или обладает дополнительными полномочиями'; return 1; }
        [[ $(stat -c '%u:%g' "$home") == "$uid:$gid" ]] || return 1
        managed_account_backup || return 1
    else
        [[ ! -e /home/$u && ! -L /home/$u ]] || { log_error "каталог /home/$u уже существует"; return 1; }
        ! getent group "$u" >/dev/null || { log_error "группа $u уже существует"; return 1; }
        managed_account_backup || return 1
        useradd --create-home --user-group --home-dir "/home/$u" --shell /bin/bash --password '!' "$u" || return 1
        log_info "создана локальная УЗ $u (пароль заблокирован, начальный пароль задаёт администратор)"
    fi
    backup_metadata "/home/$u" || return 1
    chmod 0700 -- "/home/$u" || return 1
    chage -m "${POLICY_PASS_MIN_DAYS:-1}" -M "${POLICY_PASS_MAX_DAYS:-90}" -W "${POLICY_PASS_WARN_AGE:-7}" -I "${POLICY_PASS_INACTIVE:-30}" "$u" || return 1
    # Never reset the credentials of an existing account.
    [[ $(awk -F: -v u="$u" '$1==u {print ($2!=""?"yes":"no")}' /etc/shadow) == yes ]]
}
managed_accounts_run() {
    local u seen=' '
    if (( ${#MANAGED_USERS[@]} == 0 )); then
        result_add 'УЗ-СОЗДАНИЕ' REVIEW 'Список управляемых локальных УЗ не задан' 'MANAGED_USERS' 'список из задания/эталона' 'пусто' 'Указать согласованный список локальных УЗ; не создавать пользователей с вымышленными именами.'
        return 0
    fi
    for u in "${MANAGED_USERS[@]}"; do
        if ! valid_local_name "$u" || [[ $u == root || $seen == *" $u "* ]]; then
            result_add 'УЗ-СОЗДАНИЕ' ERROR 'Некорректное/повторное имя в MANAGED_USERS'
            continue
        fi
        seen+="$u "
        probe_reviewed "${ENABLE_ACCOUNT_APPLY:-no}" "УЗ-СОЗДАНИЕ-$u" "Локальная учётная запись $u" 'local; private-group; bash; home=700; aging=baseline; no-empty-password' \
            "managed_account_read $u" "managed_account_apply $u" 'Создание только обычной локальной УЗ, без sudo/wheel. У новой УЗ пароль заблокирован до интерактивного задания администратором; затем испытать вход. Существующую УЗ изменять только с MANAGE_EXISTING_USERS=yes.' auto
    done
}
users_root_state() {
    awk -F: '$1=="root" {print ($2 ~ /^!/ || $2 ~ /^\*/ ? "locked" : "not-locked"); found=1} END{if(!found) exit 1}' /etc/shadow
}
users_root_lock() {
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes && -n ${POLICY_ADMIN_USER:-} && $POLICY_ADMIN_USER != root ]] || return 1
    id -nG "$POLICY_ADMIN_USER" | tr ' ' '\n' | grep -qx astra-admin || return 1
    backup_file /etc/shadow || return 1
    passwd -l root
}
users_admin_read() {
    [[ -n ${POLICY_ADMIN_USER:-} ]] || { echo 'не задана УЗ администратора'; return; }
    id -nG "$POLICY_ADMIN_USER" 2>/dev/null | tr ' ' '\n' | grep -qx astra-admin && echo yes || echo no
}
