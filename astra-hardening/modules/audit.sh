audit_service_state() {
    local svc=$1 prop=$2
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl show "${svc}.service" -p "$prop" --value
}
audit_active() { audit_service_state auditd ActiveState; }
audit_enabled() { audit_service_state auditd UnitFileState; }
syslog_active() { audit_service_state syslog-ng ActiveState; }
audit_installed() { systemctl list-unit-files 'auditd.service' --no-legend 2>/dev/null | grep -q '^auditd.service'; }
syslog_installed() { systemctl list-unit-files 'syslog-ng.service' --no-legend 2>/dev/null | grep -q '^syslog-ng.service'; }
audit_enable_boot() { audit_installed && systemctl enable auditd.service; }
audit_start() {
    audit_installed || return 1
    if command -v auditd >/dev/null 2>&1; then auditd -t >/dev/null 2>&1 || return 1; fi
    systemctl start auditd.service
}
syslog_start() {
    syslog_installed || return 1
    if command -v syslog-ng >/dev/null 2>&1; then syslog-ng -s >/dev/null 2>&1 || return 1; fi
    systemctl start syslog-ng.service
}
audit_rule_count() {
    command -v auditctl >/dev/null 2>&1 || { printf 'not-installed\n'; return; }
    local rules
    rules=$(auditctl -l 2>/dev/null) || return 1
    if [[ -z $rules || $rules == 'No rules' ]]; then printf 'none\n'; else printf 'configured\n'; fi
}
module_audit_run() {
    probe_reviewed "${ENABLE_AUDIT_SERVICE_APPLY:-no}" AUD-BOOT 'Автозапуск auditd' enabled audit_enabled audit_enable_boot \
        'Проверьте unit auditd и разрешите его запуск при загрузке.' auto
    probe_reviewed "${ENABLE_AUDIT_SERVICE_APPLY:-no}" AUD-SVC 'Состояние службы auditd' active audit_active audit_start \
        'Проверьте конфигурацию auditd, доступность журналов и сообщения службы.' auto
    probe_reviewed "${ENABLE_AUDIT_SERVICE_APPLY:-no}" AUD-LOG 'Состояние syslog-ng' active syslog_active syslog_start \
        'Проверьте установленный механизм системного логирования и корректность конфигурации syslog-ng.' auto
    probe AUD-RULES 'Общие правила аудита загружены' configured audit_rule_count \
        'Сверьте правила auditctl -l и /etc/audit/rules.d с утверждённой политикой. Подробные категории из таблицы 15 перечислены отдельно ниже.'
    audit_standard_run
    probe 'АУД-09' 'Наличие конфигурации и механизма запуска logrotate' yes audit_logrotate_read 'Подтвердить правила ротации и факт выполнения по журналу; наличие файла не доказывает результат ротации.'
    result_add 'АУД-10' REVIEW 'Ротация журнала PARSEC events' '/parsec/log/astra/events' '5 файлов по 8 МБ' 'ручная проверка' 'Проверить штатную ротацию журнала PARSEC через средства Astra; не подменять её общим logrotate.'
    result_add 'АУД-11' REVIEW 'Аудит входов/выходов, неуспешной авторизации, загрузки и выключения' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить состав событий в fly-admin-events и тестовой записью в журнал.'
    result_add 'АУД-12' REVIEW 'Аудит запуска и завершения приложений и процессов' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить правила регистрации запуска и завершения процессов.'
    result_add 'АУД-13' REVIEW 'Аудит chown/chmod/ACL/umask' 'audit rules / Fly events' 'изменения регистрируются' 'ручная проверка' 'Проверить правила аудита изменения прав и владельцев файлов.'
    result_add 'АУД-14' REVIEW 'Аудит доступа к критичным системным файлам' '/etc/passwd, /etc/group, /etc/shadow, /etc/sudoers, /etc/ssh/sshd_config' 'создание, изменение, удаление и открытие регистрируются' 'ручная проверка' 'Проверить правила аудита доступа к каждому указанному файлу.'
    result_add 'АУД-15' REVIEW 'Аудит изменения УЗ, групп, паролей и блокировок' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить регистрацию useradd/usermod/passwd и блокировки пользователей.'
    result_add 'АУД-16' REVIEW 'Аудит изменения СЗИ, системного ПО и системного времени' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить регистрацию изменений системных настроек и времени.'
    result_add 'АУД-17' REVIEW 'Аудит подключения носителей и монтирования' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить правила регистрации USB и mount/umount.'
    result_add 'АУД-18' REVIEW 'Аудит запуска приложений через sudo' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить регистрацию использования sudo.'
    result_add 'АУД-19' REVIEW 'Аудит модулей ядра и изменения сетевой адресации' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить регистрацию операций с модулями ядра и сетевыми параметрами.'
    result_add 'АУД-20' REVIEW 'Аудит нарушений ЗПС и попыток удалённого доступа' 'audit rules / Fly events' 'события регистрируются' 'ручная проверка' 'Проверить события блокировки неподписанных файлов и попыток удалённого доступа.'
}

syslog_enabled() { audit_service_state syslog-ng UnitFileState; }
syslog_enable_boot() { syslog_installed && systemctl enable syslog-ng.service; }
audit_conf_read() { policy_tool kv-read /etc/audit/auditd.conf "$1"; }
audit_storage_ok() {
    local log_file free_mb
    log_file=$(audit_conf_read log_file) || return 1
    [[ $log_file == /* && -d $(dirname -- "$log_file") ]] || return 1
    free_mb=$(df -Pm -- "$(dirname -- "$log_file")" | awk 'NR==2 {print $4}') || return 1
    [[ $free_mb =~ ^[0-9]+$ ]] && (( free_mb > 100 ))
}
auditd_reload_config() {
    # Older auditctl builds (including the target Astra build) reject the
    # friendly word 'reload'. HUP is the portable auditd reconfigure signal.
    command -v auditctl >/dev/null 2>&1 || return 1
    auditctl --signal HUP
}
audit_conf_apply() {
    audit_storage_ok && systemctl is-active --quiet auditd.service || { log_error 'auditd: свободное место >100 МБ и активная служба не подтверждены'; return 1; }
    local file=/etc/audit/auditd.conf tmp
    [[ -f $file && ! -L $file ]] || return 1
    backup_file "$file" || return 1
    tmp=$(mktemp /etc/audit/.ahat-auditd-XXXXXXXX) || return 1
    cp -a -- "$file" "$tmp" || { rm -f -- "$tmp"; return 1; }
    if policy_tool kv-apply "$file" max_log_file=8 num_logs=5 max_log_file_action=ROTATE flush=INCREMENTAL freq=1 space_left=100 space_left_action=SYSLOG admin_space_left=50 admin_space_left_action=SUSPEND >>"$LOG_FILE" 2>&1; then
        if systemctl is-active --quiet auditd.service && auditd_reload_config >>"$LOG_FILE" 2>&1; then
            rm -f -- "$tmp"; return 0
        fi
    fi
    log_error 'auditd: правка или перечитывание не выполнено, восстанавливаем предыдущее состояние файла'
    cat -- "$tmp" >"$file" || { log_error "не удалось восстановить содержимое $file из $tmp"; return 1; }
    auditd_reload_config >>"$LOG_FILE" 2>&1 || log_error 'перечитывание восстановленной конфигурации auditd не подтверждено'
    return 1
}
audit_standard_run() {
    local spec id key want approval=${ENABLE_AUDIT_CONFIG_APPLY:-no}
    if [[ $MODE == apply && $approval == yes ]] && ! { audit_storage_ok && systemctl is-active --quiet auditd.service; }; then
        approval=no
        log_warn '[АУД-03–08] свободное место >100 МБ или активная служба auditd не подтверждены; конфигурация не изменяется'
    fi
    probe_reviewed "${ENABLE_AUDIT_SERVICE_APPLY:-no}" 'АУД-02-BOOT' 'Автозапуск syslog-ng' enabled syslog_enabled syslog_enable_boot 'Проверить наличие пакета и службы.' auto
    for spec in 'АУД-03|max_log_file|8' 'АУД-04|num_logs|5' 'АУД-05|max_log_file_action|ROTATE' 'АУД-06a|flush|INCREMENTAL' 'АУД-06b|freq|1' 'АУД-07a|space_left|100' 'АУД-07b|space_left_action|SYSLOG' 'АУД-08a|admin_space_left|50' 'АУД-08b|admin_space_left_action|SUSPEND'; do
        IFS='|' read -r id key want <<< "$spec"
        probe_reviewed "$approval" "$id" "auditd.conf: $key" "$want" "audit_conf_read $key" audit_conf_apply 'Проверка конфигурации; применение единым набором из таблицы 15. Требуется доступ к консоли и проверка событий/ротации на стенде.' auto
    done
}

audit_logrotate_read() {
    command -v logrotate >/dev/null || { echo 'logrotate отсутствует'; return; }
    [[ -d /etc/logrotate.d ]] && find /etc/logrotate.d -maxdepth 1 -type f -print -quit | grep -q . || { echo 'нет конфигурации'; return; }
    if systemctl is-active --quiet logrotate.timer; then echo yes
    elif [[ -x /etc/cron.daily/logrotate ]] && (systemctl is-active --quiet cron.service || systemctl is-active --quiet crond.service); then echo yes
    else echo 'не подтверждён запуск timer/cron'; fi
}
