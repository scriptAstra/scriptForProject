password_empty_users() { awk -F: '$2=="" {print $1}' /etc/shadow; }
password_empty_read() {
    local users
    users=$(password_empty_users) || return 1
    if [[ -z $users ]]; then printf 'none\n'; else paste -sd, <<< "$users"; fi
}
password_empty_apply() {
    local u rc=0 listed
    # Refuse the entire change if any empty-password account lacks explicit approval.
    while IFS= read -r u; do
        [[ -n $u ]] || continue
        listed=no
        local approved
        for approved in "${LOCK_EMPTY_USERS[@]}"; do [[ $approved == "$u" ]] && listed=yes; done
        [[ $listed == yes && $u != root ]] || { log_error "УЗ $u не внесена в LOCK_EMPTY_USERS"; return 1; }
    done < <(password_empty_users)
    backup_file /etc/shadow || return 1
    while IFS= read -r u; do
        [[ -n $u ]] || continue
        # Never disable an arbitrary account with no recovery; only when explicitly authorised.
        [[ ${LOCK_EMPTY_PASSWORD_ACCOUNTS:-no} == yes ]] || return 1
        passwd -l "$u" >/dev/null || rc=1
    done < <(password_empty_users)
    return "$rc"
}
password_policy_read() {
    local key=$1 val
    [[ -r /etc/login.defs ]] || return 1
    val=$(awk -v k="$key" '$1 == k {value=$2} END {if (value!="") print value}' /etc/login.defs)
    [[ -n $val ]] || return 1
    printf '%s\n' "$val"
}
# Prepare a complete replacement in the same directory; never edit login.defs in place.
# The file argument makes it possible to exercise the writer using a disposable fixture.
password_login_defs_set_file() {
    local file=$1 key=$2 value=$3 tmp='' candidate='' rc=1
    local dir
    case $key in PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE) ;; *) return 1 ;; esac
    [[ $value =~ ^[0-9]+$ ]] || return 1
    [[ -f $file && ! -L $file && -r $file && -w $file ]] || return 1
    dir=$(dirname -- "$file") || return 1
    [[ -d $dir ]] || return 1
    tmp=$(mktemp "$dir/.login.defs.astra.XXXXXXXX") || return 1
    candidate=$(mktemp "$dir/.login.defs.content.XXXXXXXX") || { rm -f -- "$tmp"; return 1; }

    # Preserve DAC permissions, owner/group and other attributes where supported.
    # Editing only the temporary copy also leaves the original intact on failure.
    if cp -a -- "$file" "$tmp" &&
       awk -v k="$key" -v v="$value" '
           $1 == k && $0 !~ /^[[:space:]]*#/ {
               if (!replaced) { print k "\t" v; replaced=1 }
               next
           }
           {print}
           END {if (!replaced) print k "\t" v}
       ' "$file" >"$candidate" &&
       cat -- "$candidate" >"$tmp" &&
       [[ $(awk -v k="$key" '$1==k && $0 !~ /^[[:space:]]*#/ {n++; if ($2 !~ /^[0-9]+$/) bad=1} END {if (n==1 && !bad) print "ok"}' "$tmp") == ok ]] &&
       cmp -s -- "$candidate" "$tmp" &&
       mv -f -- "$tmp" "$file"; then
        rc=0
    fi
    rm -f -- "$tmp" "$candidate"
    return "$rc"
}
password_login_defs_apply() {
    local key=$1 value=$2 file=/etc/login.defs
    [[ -f $file && ! -L $file ]] || return 1
    backup_file "$file" || return 1
    # Only future account defaults are affected; existing user aging is unchanged.
    password_login_defs_set_file "$file" "$key" "$value"
}
password_pam_feature_read() {
    local feature=$1
    local conf
    case $feature in
        quality) conf=/etc/pam.d/common-password; pattern='pam_pwquality[.]so|pam_cracklib[.]so' ;;
        history) conf=/etc/pam.d/common-password; pattern='pam_pwhistory[.]so|remember=' ;;
        lockout) conf=/etc/pam.d/common-auth; pattern='pam_faillock[.]so|pam_tally2[.]so' ;;
        *) return 1 ;;
    esac
    [[ -r $conf ]] || return 1
    if grep -Ev '^[[:space:]]*(#|$)' "$conf" | grep -Eq "$pattern"; then printf 'configured\n'; else printf 'not-configured\n'; fi
}
# Astra SE 1.8 uses pam_pwquality/pam_pwhistory; apply only to a reviewed stack.
pam_library_present() {
    local f
    for f in /lib/security/"$1" /lib/*/security/"$1" /usr/lib/security/"$1" /usr/lib/*/security/"$1"; do
        [[ -f $f ]] && return 0
    done
    return 1
}
password_history_read() {
    local out
    out=$(policy_tool history-read /etc/pam.d/common-password "${POLICY_PAM_HISTORY:-4}") || return 1
    [[ $out == 'ok: '* ]] && printf 'remember=%s enforce_for_root use_authtok\n' "${POLICY_PAM_HISTORY:-4}" || printf '%s\n' "$out"
}
password_history_apply() {
    pam_library_present pam_pwhistory.so || { log_error 'pam_pwhistory.so отсутствует'; return 1; }
    backup_file /etc/pam.d/common-password || return 1
    policy_tool history-apply /etc/pam.d/common-password "${POLICY_PAM_HISTORY:-4}" >>"$LOG_FILE" 2>&1
}
password_quality_read() {
    local out
    out=$(policy_tool quality-read /etc/pam.d/common-password) || return 1
    [[ $out == 'ok: '* ]] && printf 'соответствует ПАР-01–09\n' || printf '%s\n' "$out"
}
password_quality_apply() {
    pam_library_present pam_pwquality.so || pam_library_present pam_cracklib.so || return 1
    backup_file /etc/pam.d/common-password || return 1
    policy_tool quality-apply /etc/pam.d/common-password >>"$LOG_FILE" 2>&1
}
password_lockout_read() {
    local out
    out=$(policy_tool lockout-read /etc/pam.d/common-auth "$1") || return 1
    if [[ $out == 'ok: '* ]]; then
        case $1 in deny) echo 5;; unlock_time) echo 900;; even_deny_root) echo yes;; esac
    else printf '%s\n' "$out"; fi
}
password_lockout_context_ok() {
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes && -n ${POLICY_ADMIN_USER:-} && $POLICY_ADMIN_USER != root ]] || return 1
    valid_local_name "$POLICY_ADMIN_USER" || return 1
    id -nG "$POLICY_ADMIN_USER" 2>/dev/null | tr ' ' '\n' | grep -qx astra-admin
}
password_lockout_apply() {
    password_lockout_context_ok || { log_error 'PAM: альтернативная административная УЗ не подтверждена'; return 1; }
    pam_library_present pam_faillock.so || return 1
    backup_file /etc/pam.d/common-auth || return 1
    policy_tool lockout-apply /etc/pam.d/common-auth "${PAM_GLOBAL_LOCKOUT_APPROVED:-no}" >>"$LOG_FILE" 2>&1
}
password_delay_read() {
    awk '$1=="auth" && $0 !~ /^[[:space:]]*#/ && $0 ~ /pam_faildelay[.]so/ {for(i=1;i<=NF;i++) if($i=="delay=3000000") ok=1} END{print ok?"3":"не подтверждено"}' /etc/pam.d/common-auth
}
password_delay_apply() {
    local file=/etc/pam.d/common-auth
    pam_library_present pam_faildelay.so || { log_error 'pam_faildelay.so отсутствует'; return 1; }
    backup_file "$file" || return 1
    policy_tool faildelay-apply "$file" 3000000 >>"$LOG_FILE" 2>&1
}
password_inactive_read() { useradd -D | awk -F= '$1=="INACTIVE" {print $2}'; }
password_inactive_apply() {
    backup_file /etc/default/useradd || return 1
    useradd -D -f "${POLICY_PASS_INACTIVE:-30}"
}

module_password_run() {
    local quality_approval=${ENABLE_PAM_APPLY:-no} history_approval=${ENABLE_PAM_APPLY:-no} lockout_approval=${ENABLE_PAM_LOCKOUT_APPLY:-no}
    # Check installed modules and transformation of the actual stack before changing it.
    if [[ $MODE == apply && $quality_approval == yes ]]; then
        if ! { pam_library_present pam_pwquality.so || pam_library_present pam_cracklib.so; } || ! policy_tool quality-plan /etc/pam.d/common-password >>"$LOG_FILE" 2>&1; then
            log_warn '[ПАР-01–09] предварительная проверка PAM не пройдена; конфигурация качества не изменяется'
            quality_approval=no
        fi
        if ! pam_library_present pam_pwhistory.so || ! policy_tool history-plan /etc/pam.d/common-password "${POLICY_PAM_HISTORY:-4}" >>"$LOG_FILE" 2>&1; then
            log_warn '[ПАР-10] отсутствует модуль истории или неподдерживаемый порядок PAM; конфигурация истории не изменяется'
            history_approval=no
        fi
    fi
    if [[ $MODE == apply && $lockout_approval == yes ]]; then
        if ! password_lockout_context_ok || ! pam_library_present pam_faillock.so || ! policy_tool lockout-plan /etc/pam.d/common-auth "${PAM_GLOBAL_LOCKOUT_APPROVED:-no}" >>"$LOG_FILE" 2>&1; then
            log_warn '[ПАР-15/16/18] предварительная проверка стека или альтернативного административного доступа не пройдена; блокировка не меняется'
            lockout_approval=no
        fi
    fi
    probe_reviewed "${LOCK_EMPTY_PASSWORD_ACCOUNTS:-no}" '2.1.1(а,б)' 'Учётные записи с пустым паролем' none password_empty_read password_empty_apply \
        'Проверьте список УЗ и их назначение; автоматическая блокировка требует LOCK_EMPTY_PASSWORD_ACCOUNTS=yes и предварительной проверки альтернативного доступа.' auto

    # Baseline values below are project defaults, not universal FSTEC requirements.
    # An operator must reconcile them with the comparison table and approved policy.
    local key target
    for key in PASS_MAX_DAYS PASS_MIN_DAYS PASS_WARN_AGE; do
        case $key in
            PASS_MAX_DAYS) target=${POLICY_PASS_MAX_DAYS:-90} ;;
            PASS_MIN_DAYS) target=${POLICY_PASS_MIN_DAYS:-1} ;;
            PASS_WARN_AGE) target=${POLICY_PASS_WARN_AGE:-7} ;;
        esac
        probe_apply "PWD-$key" "Парольная политика по умолчанию: $key" "$target" \
            "password_policy_read $key" "password_login_defs_apply $key $target" \
            'Проверьте /etc/login.defs и политику организации. Изменение влияет на значения по умолчанию для новых учётных записей, но не меняет сроки существующих паролей.' auto
    done
    probe_reviewed "$quality_approval" 'PWD-PAM-QUALITY' 'ПАР-01–09: сложность паролей PAM' 'соответствует ПАР-01–09' \
        password_quality_read password_quality_apply 'Требования minlen=12, credits=-1, difok=2, usercheck/gecoscheck и enforce_for_root. Изменение только после проверки стека и консоли.' auto
    probe_reviewed "$history_approval" 'PWD-PAM-HISTORY' 'ПАР-10: история паролей PAM' "remember=${POLICY_PAM_HISTORY:-4} enforce_for_root use_authtok" \
        password_history_read password_history_apply 'Проверить наличие pam_pwhistory.so и корректность стека; после изменения отдельно испытать смену пароля на тестовой УЗ. pam-auth-update может пересоздать файл.' auto
    probe_reviewed "$lockout_approval" 'ПАР-15' 'PAM: число неудачных попыток' 5 'password_lockout_read deny' password_lockout_apply 'Настройка только уже существующего поддерживаемого стека faillock; проверить восстановительный доступ.' auto
    probe_reviewed "$lockout_approval" 'ПАР-16' 'PAM: счётчик действует для root' yes 'password_lockout_read even_deny_root' password_lockout_apply 'Проверить восстановительный доступ до включения блокировки root.' auto
    probe_apply 'ПАР-17' 'PAM: задержка после неудачной попытки (сек)' 3 password_delay_read password_delay_apply 'Таблица 11: auth pam_faildelay.so delay=3000000; проверить фактическую задержку на тестовой УЗ.' auto
    probe_reviewed "$lockout_approval" 'ПАР-18' 'PAM: время разблокировки (сек)' 900 'password_lockout_read unlock_time' password_lockout_apply 'Проверить параметры faillock и испытать блокировку на тестовой УЗ.' auto
    probe_apply 'ПАР-14' 'Неактивность после истечения пароля (новые УЗ)' "${POLICY_PASS_INACTIVE:-30}" password_inactive_read password_inactive_apply 'Для существующих УЗ используйте только согласованный перечень MANAGED_USERS; см. модуль users.' auto
}
