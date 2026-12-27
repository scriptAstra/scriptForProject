# Preliminary checks: project report tables 17–22 (OS, packages, access, safety).
# No system configuration changes; no package installation or change of security context.
trusted_path() {
    local p=$1 owner mode
    [[ $p == /* && $p != *$'\n'* && $p != *'/../'* && $p != */.. ]] || return 1
    while :; do
        [[ ! -L $p && -e $p ]] || return 1
        read -r owner mode < <(stat -c '%u %a' -- "$p") || return 1
        [[ $owner == 0 && $mode =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$mode & 8#022) == 0 )) || return 1
        [[ $p == / ]] && break
        p=$(dirname -- "$p") || return 1
    done
}
safe_output_dir() {
    local p=$1 parent
    [[ $p == /* && $p != / && $p != *$'\n'* && $(realpath -s -- "$p") == "$p" && ! -L $p ]] || return 1
    if [[ -d $p ]]; then
        trusted_path "$p" || return 1
    else
        parent=$(dirname -- "$p") || return 1
        [[ -d $parent ]] && trusted_path "$parent" || return 1
        mkdir -m 0700 -- "$p" || return 1
        trusted_path "$p" || return 1
    fi
}
project_trusted() {
    local f
    trusted_path "$BASE_DIR" || return 1
    for f in "$BASE_DIR/main.sh" "$BASE_DIR/gui.py" "$BASE_DIR"/lib/*.sh "$BASE_DIR"/lib/*.py "$BASE_DIR"/modules/*.sh "$BASE_DIR/config/suid.whitelist"; do
        [[ -f $f ]] && trusted_path "$f" || return 1
    done
    trusted_path "$CONFIG_FILE"
}
module_selection_validate() {
    local requested=$1 m seen=' '
    [[ $requested =~ ^[a-z][a-z0-9_]*([,\ ][a-z][a-z0-9_]*)*$ ]] || return 1
    for m in ${requested//,/ }; do
        case $m in network|time|ssh|password|audit|users|access|integrity|kernel) ;; *) return 1;; esac
        [[ $seen != *" $m "* && -f $BASE_DIR/modules/$m.sh && ! -L $BASE_DIR/modules/$m.sh ]] || return 1
        seen+="$m "
    done
}
preflight_selected() { [[ " ${RUN_MODULES//,/ } " == *" $1 "* ]]; }
# Use the numerical output documented in pdp-id --ilevel; never change the context.
integrity_level_is_high() {
    local v=${1//[[:space:]]/}
    [[ $v =~ ^0*63$ || ${v,,} =~ ^0x0*3f$ ]]
}
preflight_note() {
    local status=$1 id=$2 message=$3
    printf '%s\t%s\t%s\n' "$status" "$id" "$message" >> "$PREFLIGHT_FILE" || return 1
    case $status in
        BLOCK) PREFLIGHT_BLOCKS=$((PREFLIGHT_BLOCKS+1)); log_error "[$id] $message";;
        WARN) log_warn "[$id] $message";;
        OK) log_info "[$id] $message";;
    esac
}
preflight_command() {
    local id=$1 name=$2 severity=$3
    if command -v "$name" >/dev/null 2>&1; then preflight_note OK "$id" "доступна утилита $name"; else preflight_note "$severity" "$id" "утилита $name отсутствует; установка автоматически не выполняется"; fi
}
preflight_run() {
    local severity=WARN f raw out version item m flag astra_cmd
    PREFLIGHT_BLOCKS=0
    PREFLIGHT_FILE="$LOG_DIR/preflight_$RUN_ID.tsv"
    MANIFEST_FILE="$LOG_DIR/source_manifest_$RUN_ID.txt"
    printf 'Статус\tТребование\tРезультат\n' > "$PREFLIGHT_FILE" || return 1
    [[ $MODE == apply ]] && severity=BLOCK
    version=$(os_version)
    if [[ -f /etc/astra_version && ( $version == 1.8.6 || $version == 1.8.6.39 ) ]]; then
        preflight_note OK ОС-01 "ветка 1.8.6: $version; точный номер сборки проверяется по установочному стенду"
    else
        preflight_note "$severity" ОС-01 "вне целевой ветки 1.8.6: $version; изменения не разрешены"
    fi
    if [[ $(uname -m) == x86_64 ]]; then preflight_note OK ОС-03 'x86_64'; else preflight_note "$severity" ОС-03 'архитектура не соответствует тестовому стенду x86_64'; fi
    preflight_command ОС-04 dpkg "$severity"
    preflight_command ОС-05 systemctl "$severity"
    if [[ -d /run/systemd/system ]]; then preflight_note OK ОС-05 'systemd запущен'; else preflight_note "$severity" ОС-05 'запущенный systemd не подтверждён'; fi
    for item in bash awk sed grep stat find cp mv mktemp sha256sum python3; do preflight_command ПО-01/03 "$item" BLOCK; done
    if [[ $EXPORT == 1 ]]; then
        if python3 -c 'import reportlab' >/dev/null 2>&1 && [[ -r /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf ]]; then preflight_note OK БЗ-07 'ReportLab и шрифт DejaVu Sans доступны'; else preflight_note BLOCK БЗ-07 'Для запрошенного экспорта не подтверждены ReportLab/DejaVu Sans; изменения не начаты'; fi
    fi
    if [[ -f /etc/astra_version ]]; then
        raw=$(LC_ALL=C pdp-id --ilevel 2>/dev/null) || raw='не удалось прочитать'
        if integrity_level_is_high "$raw"; then preflight_note OK ПО-02/ПД-02 'уровень целостности 63 (как в успешном испытании команды)'; else preflight_note "$severity" ПО-02/ПД-02 "не подтверждён уровень 63: $raw; используйте штатный разрешённый административный сеанс"; fi
        for item in astra-mic-control astra-mac-control; do
            astra_cmd=$item
            if out=$(LC_ALL=C astra_control_read) && [[ $out == enabled ]]; then
                preflight_note OK ОС-02 "$item: active"
            else
                preflight_note "$severity" ОС-02 "$item: активность не подтверждена; не отключать и не изменять механизм автоматически"
            fi
        done
    else
        preflight_note WARN ОС-02 'мандатный контекст не проверяется вне Astra Linux'
    fi
    if [[ $MODE == apply ]]; then
        if [[ ${VM_CONSOLE_CONFIRMED:-no} == yes ]]; then preflight_note OK ПД-03 'оператор подтвердил доступ к консоли и восстановлению'; else preflight_note BLOCK ПД-03 'нет подтверждения консольного доступа (ключ -C или VM_CONSOLE_CONFIRMED=yes)'; fi
        for flag in ENABLE_RISKY ENABLE_FIREWALL_APPLY ENABLE_PAM_APPLY ENABLE_PAM_LOCKOUT_APPLY ENABLE_ACCOUNT_APPLY ENABLE_PERMISSION_APPLY ENABLE_BROAD_PERMISSION_APPLY ENABLE_AUDIT_CONFIG_APPLY ENABLE_NETWORK_SYSCTL_APPLY ENABLE_TIME_APPLY ENABLE_SSH_APPLY ENABLE_BOOT_APPLY ENABLE_ASTRA_CONTROLS_APPLY ENABLE_ROOT_LOCK_APPLY ENABLE_SUDO_POLICY_APPLY ENABLE_AUDIT_SERVICE_APPLY ENABLE_SESSION_POLICY_APPLY PAM_GLOBAL_LOCKOUT_APPROVED NTP_SOURCE_REVIEWED FIREWALL_RULES_REVIEWED LOCK_EMPTY_PASSWORD_ACCOUNTS MANAGE_EXISTING_USERS; do
            case ${!flag:-no} in yes|no) preflight_note OK ВХ-02 "$flag=${!flag:-no}";; *) preflight_note BLOCK ВХ-02 "недопустимое значение $flag, ожидается yes/no";; esac
        done
    fi
    # Module-specific prerequisites. Missing optional features are not installed from the internet.
    if preflight_selected time; then
        preflight_command ВРМ-02 timedatectl WARN
        [[ -n ${POLICY_TIMEZONE:-} ]] || preflight_note WARN ВРМ-03 'POLICY_TIMEZONE не задан; часовой пояс не выбирается программой'
        [[ -n ${POLICY_NTP_SERVER:-} ]] || preflight_note WARN ВРМ-01 'нет утверждённого NTP-источника; автоматическое включение NTP без согласования запрещено'
    fi
    if preflight_selected network; then
        preflight_command СЕТ-01 sysctl WARN
        preflight_command СЕТ-08 astra-ufw-control WARN
        preflight_command СЕТ-08a ufw WARN
        (( ${#POLICY_FIREWALL_RULES[@]} )) || preflight_note WARN СЕТ-10 'правила организации не заданы; межсетевой экран не перенастраивается'
    fi
    if preflight_selected ssh; then
        preflight_command ПО-06 sshd WARN
        (( ${#POLICY_SSH_USERS[@]} )) || preflight_note WARN SSH-03 'список разрешённых SSH-пользователей не задан'
        [[ -n ${POLICY_SSH_ADMIN:-} && ${VM_CONSOLE_CONFIRMED:-no} == yes ]] || preflight_note WARN ПД-03 'не определена существующая УЗ astra-admin или не подтверждена локальная консоль; изменения SSH не разрешены'
    fi
    if preflight_selected password; then
        preflight_command ПАР-14 useradd WARN
        [[ ${ENABLE_PAM_LOCKOUT_APPLY:-no} == yes && -n ${POLICY_ADMIN_USER:-} ]] || preflight_note WARN ПАР-15/16/18 'нужна существующая административная УЗ astra-admin и подтверждённая консоль'
    fi
    if preflight_selected users; then
        for item in getent useradd chage; do preflight_command УЗ-СОЗДАНИЕ "$item" WARN; done
        (( ${#MANAGED_USERS[@]} )) || preflight_note WARN УЗ-СОЗДАНИЕ 'MANAGED_USERS пуст; тестовая УЗ не создаётся автоматически'
        for item in "${MANAGED_USERS[@]}"; do
            if ! valid_local_name "$item" || [[ $item == root ]]; then preflight_note BLOCK УЗ-СОЗДАНИЕ 'некорректное имя в списке MANAGED_USERS'; fi
        done
    fi
    if preflight_selected audit; then
        for item in auditd auditctl syslog-ng; do preflight_command ПО-05 "$item" WARN; done
    fi
    if preflight_selected integrity; then
        preflight_command ПО-07 afick WARN
        [[ -n ${AFICK_TRUSTED_DB:-} ]] || preflight_note WARN ЦЕЛ-03 'нет доверенного эталона Afick; автоматически не переинициализируется'
    fi
    if preflight_selected kernel; then preflight_command ЯДР sysctl WARN; fi
    if preflight_selected access; then preflight_command ПО-04 astra-mic-control WARN; fi
    (cd "$BASE_DIR" && sha256sum main.sh gui.py lib/*.sh lib/*.py modules/*.sh config/reference.conf config/suid.whitelist) > "$MANIFEST_FILE" || return 1
    printf 'предварительная проверка: %s\nконтрольные суммы исходников: %s\n' "$PREFLIGHT_FILE" "$MANIFEST_FILE"
    (( PREFLIGHT_BLOCKS == 0 ))
}
