list_passwd()  { printf '%s\n' /etc/passwd; }
list_group()   { printf '%s\n' /etc/group; }
list_shadow()  { printf '%s\n' /etc/shadow; }

list_running_bins() {
    {
        local p
        for p in /proc/[0-9]*/exe; do readlink -f -- "$p" 2>/dev/null; done
        awk '$6 ~ /^\// {print $6}' /proc/[0-9]*/maps 2>/dev/null
    } | sort -u | while IFS= read -r f; do [[ -f $f ]] && printf '%s\n' "$f"; done
}

list_running_parents() {
    local f d
    while IFS= read -r f; do
        d=$f
        while d=$(dirname "$d"); [[ $d != / && $d != . ]]; do
            printf '%s\n' "$d"
        done
    done < <(list_running_bins) | sort -u
}

list_running_all() {
    list_running_bins
    list_running_parents
}

list_cron_sources() {
    printf '%s\n' /etc/crontab
    find /etc/cron.d /var/spool/cron -type f 2>/dev/null
}

list_cron_targets() {
    list_cron_sources \
        | xargs -r cat 2>/dev/null \
        | grep -vE '^[[:space:]]*(#|$|[A-Za-z_]+=)' \
        | grep -Eo '(^|[[:space:]=;|&(])/[A-Za-z0-9._/+-]+' \
        | sed -E 's/^[^/]*//' | sort -u \
        | while IFS= read -r p; do [[ -f $p ]] && printf '%s\n' "$p"; done
}

list_cron_periodic_scripts() {
    find /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -type f 2>/dev/null
}

list_cron_system() {
    local p
    for p in /etc/crontab; do
        [[ -e $p ]] && printf '%s\n' "$p"
    done
    find /etc/cron.d -type f 2>/dev/null
}

list_cron_user() {
    find /var/spool/cron -type f 2>/dev/null
}

list_static_scripts() {
    find -L /etc/rc*.d -type f 2>/dev/null
    find /etc/systemd /lib/systemd /usr/lib/systemd /run/systemd -type f -name '*.service' 2>/dev/null
}

list_system_bins() {
    local dirs=("${SYS_BIN_DIRS[@]}" "/lib/modules/$(uname -r)")
    find -H "${dirs[@]}" -xdev -type f -perm /022 2>/dev/null
}

module_integrity_run() {
    file_exact_rule 'ФАЙ-01' 644 root:root /etc/passwd
    file_exact_rule 'ФАЙ-02' 644 root:root /etc/group
    file_exact_rule 'ФАЙ-03' 640 root:shadow /etc/shadow
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.2" "Исполняемые файлы запущенных процессов, библиотеки и их каталоги: go-w" \
        "perm_check 022 list_running_all" "perm_apply 022 list_running_all"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.3" "Файлы, вызываемые из заданий cron: go-w" \
        "perm_check 022 list_cron_targets" "perm_apply 022 list_cron_targets"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.5" "Скрипты /etc/rc*.d и файлы .service: o-w" \
        "perm_check 002 list_static_scripts" "perm_apply 002 list_static_scripts" \
        'цели скриптов /etc/rc*.d и файлов .service' 'без права записи для other' "perm_report 002 list_static_scripts" \
        'Символические ссылки SysV проверяются по целевому файлу; права самих ссылок не меняются. Проверьте список целей перед применением.'
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.6(а)" "Скрипты cron: go-w, сохраняются биты исполнения" \
        "perm_check 022 list_cron_periodic_scripts" "perm_apply 022 list_cron_periodic_scripts"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.6(б)" "Системные файлы-расписания cron: go-w" \
        "perm_check 022 list_cron_system" "perm_apply 022 list_cron_system"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.7" "Пользовательские файлы заданий cron: go-w" \
        "perm_check 022 list_cron_user" "perm_apply 022 list_cron_user"
    req_reviewed "${ENABLE_BROAD_PERMISSION_APPLY:-no}" "2.3.8" "Системные исполняемые файлы, библиотеки, модули ядра: go-w" \
        "perm_check 022 list_system_bins" "perm_apply 022 list_system_bins"
    integrity_standard_run
}

file_exact_read() {
    local f actual issues=''
    for f in "${permission_paths[@]}"; do
        if [[ ! -e $f || -L $f ]]; then issues+="$f: отсутствует или ссылка; "; continue; fi
        actual=$(stat -c '%a %U:%G' -- "$f") || return 1
        [[ $actual == "$permission_mode $permission_owner" ]] || issues+="$f: $actual; "
    done
    [[ -z $issues ]] && printf '%s %s\n' "$permission_mode" "$permission_owner" || printf '%s\n' "$issues"
}
file_exact_apply() {
    local f oldmode uid gid user group
    IFS=: read -r user group <<< "$permission_owner"
    getent passwd "$user" >/dev/null && getent group "$group" >/dev/null || return 1
    # Preflight all requested objects; never create missing files or follow links.
    for f in "${permission_paths[@]}"; do
        [[ ( -f $f || -d $f ) && ! -L $f ]] || return 1
    done
    for f in "${permission_paths[@]}"; do
        [[ $(stat -c '%a %U:%G' -- "$f") == "$permission_mode $permission_owner" ]] && continue
        read -r oldmode uid gid < <(stat -c '%a %u %g' -- "$f") || return 1
        backup_metadata "$f" || return 1
        if ! chown -- "$permission_owner" "$f" || ! chmod -- "$permission_mode" "$f"; then
            chown -- "$uid:$gid" "$f" && chmod -- "$oldmode" "$f" || log_error "не удалось восстановить атрибуты $f"
            return 1
        fi
    done
}
file_exact_rule() {
    local id=$1 permission_mode=$2 permission_owner=$3; shift 3
    local -a permission_paths=("$@")
    probe_reviewed "${ENABLE_PERMISSION_APPLY:-no}" "$id" "Точные права и владелец: ${permission_paths[*]}" "$permission_mode $permission_owner" file_exact_read file_exact_apply 'Эталон из таблицы 13. Метаданные сохраняются; изменение только при явном разрешении. Отсутствующие объекты не создаются.' auto
}
integrity_umask_read() {
    local f out
    for f in /etc/profile /etc/bash.bashrc; do
        [[ -r $f ]] || return 1
        out=$(awk '$1=="umask"{print $2}' "$f" | sort -u | paste -sd ' ')
        [[ $out == 077 || $out == 0077 ]] || { printf '%s: %s\n' "$f" "${out:-absent}"; return; }
    done
    echo 077
}
integrity_homes_read() {
    local u uid home actual bad=''
    while IFS=: read -r u uid home; do
        [[ $home == /home/* && -d $home && ! -L $home ]] || { bad+="$u: нестандартный/отсутствующий home; "; continue; }
        actual=$(stat -c '%a %u' "$home") || return 1
        [[ $actual == "700 $uid" ]] || bad+="$u: $actual; "
    done < <(awk -F: '$3>=1000 && $3<65534 && $7!~/(nologin|false)$/ {print $1 ":" $3 ":" $6}' /etc/passwd)
    [[ -z $bad ]] && echo yes || printf '%s\n' "$bad"
}
afick_installed_read() {
    local status
    status=$(dpkg-query -W -f='${db:Status-Status}' afick 2>/dev/null) || status=absent
    printf '%s\n' "$status"
}
afick_paths_read() {
    local path missing=''
    [[ -r /etc/afick.conf ]] || { echo 'нет /etc/afick.conf'; return; }
    # Explicit inclusions, not a proof of effective scope/absence of exclusions.
    for path in /boot /bin /sbin /usr/bin /usr/sbin /lib /usr/lib /etc /etc/pam.d /etc/ssh /etc/audit /etc/parsec; do
        awk -v p="$path" '$0 !~ /^[[:space:]]*#/ && $1==p {found=1} END{exit !found}' /etc/afick.conf || missing+="$path "
    done
    [[ -z $missing ]] && echo 'явные записи обнаружены' || printf 'не найдены явные записи: %s\n' "$missing"
}
afick_database_path() {
    if [[ -n ${AFICK_TRUSTED_DB:-} ]]; then printf '%s\n' "$AFICK_TRUSTED_DB"; return 0; fi
    [[ -r /etc/afick.conf ]] || return 1
    awk -F'[=[:space:]]+' '$0 !~ /^[[:space:]]*#/ && ($1=="database" || $1=="dbfile" || $1=="database_file") {gsub(/["\047]/,"",$2); if($2 ~ /^\//) {print $2; exit}}' /etc/afick.conf
}
afick_database_files_present() {
    local db=$1
    # Afick may use a single-file backend or a DBM backend with sidecar files.
    # Do not assume that the configured database prefix is itself a regular file.
    [[ -f $db && ! -L $db && -s $db ]] && return 0
    [[ -f ${db}.dir && ! -L ${db}.dir && -s ${db}.dir &&
       -f ${db}.pag && ! -L ${db}.pag && -s ${db}.pag &&
       -f ${db}.ctr && ! -L ${db}.ctr && -s ${db}.ctr ]]
}
afick_database_read() {
    local db
    db=$(afick_database_path) || { echo 'путь базы не найден в afick.conf'; return; }
    if afick_database_files_present "$db"; then echo present; else echo absent; fi
}
afick_paths_apply() {
    [[ -f /etc/afick.conf && ! -L /etc/afick.conf ]] || return 1
    backup_file /etc/afick.conf || return 1
    policy_tool afick-paths-apply /etc/afick.conf >>"$LOG_FILE" 2>&1
}
afick_database_apply() {
    local db
    command -v afick >/dev/null 2>&1 || { log_error 'Afick не установлен'; return 1; }
    db=$(afick_database_path) || { log_error 'Afick: путь базы не найден в /etc/afick.conf'; return 1; }
    [[ $db == /* && $db != *'/../'* ]] || { log_error 'Afick: небезопасный путь базы'; return 1; }
    if afick_database_files_present "$db"; then
        log_info 'Afick: существующая база сохранена; переинициализация запрещена'
        return 0
    fi
    backup_file /etc/afick.conf || return 1
    afick -i >>"$LOG_FILE" 2>&1 || { log_error 'Afick: инициализация базы завершилась ошибкой'; return 1; }
    afick_database_files_present "$db" || { log_error "Afick не создал ожидаемую базу $db (или DBM sidecar-файлы)"; return 1; }
    # -k returns non-zero when it finds filesystem differences; that is not
    # proof that initialization failed. -p is a read-only database-open check.
    afick -p >/dev/null 2>&1 || { log_error 'Afick: созданная база не открывается для чтения'; return 1; }
}
afick_schedule_read() {
    local f
    for f in /etc/cron.daily/*afick* /etc/cron.weekly/*afick*; do [[ -f $f && -x $f ]] && { echo present; return; }; done
    echo 'не найдено исполняемое задание cron.daily/weekly'
}
integrity_standard_run() {
    file_exact_rule 'ФАЙ-04' 400 root:root /etc/crontab
    local -a files=() dirs=() cron_exec=()
    local f
    for f in /etc/cron.d/anacron /etc/anacrontab; do [[ -e $f ]] && files+=("$f"); done
    if (( ${#files[@]} )); then file_exact_rule 'ФАЙ-05' 644 root:root "${files[@]}"; else req_skip 'ФАЙ-05' 'Anacron' 'файлы отсутствуют; уточнить наличие пакета'; fi
    for f in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do dirs+=("$f"); done
    file_exact_rule 'ФАЙ-06' 755 root:root "${dirs[@]}"
    # Do not make non-executable placeholders or arbitrary files executable.
    while IFS= read -r -d '' f; do cron_exec+=("$f"); done < <(find "${dirs[@]}" -maxdepth 1 -type f -perm /111 -print0 2>/dev/null)
    if (( ${#cron_exec[@]} )); then file_exact_rule 'ФАЙ-06-СКРИПТЫ' 755 root:root "${cron_exec[@]}"; fi
    file_exact_rule 'ФАЙ-07' 644 root:root /etc/profile
    file_exact_rule 'ФАЙ-08' 444 root:root /etc/bash.bashrc
    file_exact_rule 'ФАЙ-09' 644 root:root /etc/fstab
    file_exact_rule 'ФАЙ-10' 755 root:root /etc/modprobe.d
    dirs=()
    for f in /etc/rc{0,1,2,3,4,5,6,S}.d; do dirs+=("$f"); done
    file_exact_rule 'ФАЙ-11' 755 root:root "${dirs[@]}"
    probe_reviewed "${ENABLE_SESSION_POLICY_APPLY:-no}" 'ФАЙ-12' 'Явные umask в системных профилях' 077 integrity_umask_read integrity_umask_apply 'Проверить итоговый umask в новой оболочке; конфликтующие ветви не переписываются автоматически.' auto
    probe 'ФАЙ-14' 'Локальные домашние каталоги: 700 и владелец' yes integrity_homes_read 'Корректировать только согласованные локальные УЗ; не менять владельца чужого каталога автоматически.'
    file_exact_rule 'ФАЙ-17' 750 root:adm /var/log/audit
    file_exact_rule 'ФАЙ-18' 640 root:adm /var/log/audit/audit.log
    files=(); for f in /var/log/audit/audit.log.*; do [[ -f $f && ! -L $f ]] && files+=("$f"); done
    if (( ${#files[@]} )); then file_exact_rule 'ФАЙ-19' 440 root:adm "${files[@]}"; else req_skip 'ФАЙ-19' 'Ротированные журналы' 'на момент проверки отсутствуют'; fi
    probe 'ЦЕЛ-01' 'Пакет Afick' installed afick_installed_read 'Установить только из разрешённого репозитория Astra.'
    probe_reviewed "${ENABLE_AFICK_APPLY:-yes}" 'ЦЕЛ-02' 'Явные пути в afick.conf' 'явные записи обнаружены' afick_paths_read afick_paths_apply 'Таблица 16: добавить перечень критичных каталогов; проверить эффективный охват и исключения Afick.' auto
    probe_reviewed "${ENABLE_AFICK_APPLY:-yes}" 'ЦЕЛ-03' 'Файл базы контрольных сумм Afick' present afick_database_read afick_database_apply 'База создаётся только при отсутствии существующей базы; существующая доверенная база не перезаписывается.' auto
    probe 'ЦЕЛ-04' 'Задание периодического запуска Afick' present afick_schedule_read 'Подтвердить фактическое выполнение задания и отсутствие ошибок; при systemd timer проверить отдельно.'
    local vartmp_state
    vartmp_state=$(integrity_vartmp_read 2>/dev/null || echo 'нет отдельной ФС')
    if [[ $vartmp_state == 'нет отдельной ФС' ]]; then
        result_add 'УСТ-03' REVIEW 'Для /var/tmp не выделена отдельная ФС' '/var/tmp' 'отдельная ФС с noexec,nodev,nosuid' "$vartmp_state" 'Проверить разметку по таблице 6; отдельный раздел нельзя безопасно создать изменением fstab.'
    else
        probe_reviewed "${ENABLE_BOOT_APPLY:-no}" 'УСТ-03' 'Опции отдельной ФС /var/tmp' 'noexec,nodev,nosuid' integrity_vartmp_read integrity_vartmp_apply 'Таблица 6: обновить fstab и перемонтировать только существующую отдельную ФС; после изменения проверить доступность временных каталогов.' auto
    fi
    probe_reviewed "${ENABLE_BOOT_APPLY:-no}" 'УСТ-04' 'Поле passno для локальных проверяемых ФС' yes integrity_fstab_read integrity_fstab_apply 'Таблица 6: root=1, остальные ext2/3/4, xfs, btrfs=2; swap, сетевые и псевдо-ФС не меняются.' auto
}
integrity_vartmp_read() {
    local opts
    opts=$(findmnt -rn --mountpoint /var/tmp -o OPTIONS) || { echo 'нет отдельной ФС'; return; }
    if [[ ",$opts," == *,noexec,* && ",$opts," == *,nodev,* && ",$opts," == *,nosuid,* ]]; then echo 'noexec,nodev,nosuid'; else printf '%s\n' "$opts"; fi
}
integrity_fstab_read() {
    awk '$0 !~ /^[[:space:]]*#/ && NF && $3 ~ /^(ext[234]|xfs|btrfs)$/ {n++; if(NF<6 || ($2=="/" && $6!=1) || ($2!="/" && $6!=2)) {bad=1; printf "%s=%s; ",$2,$6}} END{if(!n)print "нет проверяемых ФС"; else if(!bad) print "yes"; else print "проверить passno"}' /etc/fstab
}
integrity_fstab_apply() {
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes && -f /etc/fstab && ! -L /etc/fstab ]] || return 1
    backup_file /etc/fstab || return 1
    policy_tool fstab-passno-apply /etc/fstab >>"$LOG_FILE" 2>&1
}
integrity_vartmp_apply() {
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes && -f /etc/fstab && ! -L /etc/fstab ]] || return 1
    [[ -n $(findmnt -rn --mountpoint /var/tmp -o SOURCE 2>/dev/null) ]] || return 1
    backup_file /etc/fstab || return 1
    policy_tool fstab-vartmp-apply /etc/fstab >>"$LOG_FILE" 2>&1 || return 1
    if ! mount -o remount,noexec,nodev,nosuid /var/tmp >>"$LOG_FILE" 2>&1; then
        local backup="$BACKUP_DIR/etc/fstab"
        [[ -f $backup ]] && cat -- "$backup" >/etc/fstab
        log_error 'не удалось перемонтировать /var/tmp; fstab восстановлен из резервной копии'
        return 1
    fi
    [[ $(integrity_vartmp_read) == 'noexec,nodev,nosuid' ]]
}

integrity_umask_apply() {
    local f
    for f in /etc/profile /etc/bash.bashrc; do backup_file "$f" || return 1; done
    for f in /etc/profile /etc/bash.bashrc; do
        if ! policy_tool shell-block "$f" umask >>"$LOG_FILE" 2>&1; then
            log_error "Не удалось изменить $f; проверить резервные копии обоих профилей"
            return 1
        fi
    done
}
