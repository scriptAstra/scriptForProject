kernel_sysctl_check() {
    local key=$1 want=$2 cur
    cur=$(sysctl -n "$key" 2>/dev/null) || return 1
    if [[ $want == '>='* ]]; then
        [[ $cur =~ ^[0-9]+$ && ${want#>=} =~ ^[0-9]+$ ]] && (( cur >= ${want#>=} ))
    else
        [[ $cur == "$want" ]]
    fi
}
kernel_sysctl_apply() {
    local key=$1 val=${2#>=} oldtmp='' created=0
    [[ $key =~ ^[a-zA-Z0-9_.]+$ && $val =~ ^[0-9]+$ && $SYSCTL_FILE == /* && ! -L $SYSCTL_FILE ]] || return 1
    if [[ -e $SYSCTL_FILE ]]; then
        [[ -f $SYSCTL_FILE ]] || return 1
        backup_file "$SYSCTL_FILE" || return 1
        oldtmp=$(mktemp "$(dirname "$SYSCTL_FILE")/.ahat-sysctl-XXXXXXXX") || return 1
        cp -a -- "$SYSCTL_FILE" "$oldtmp" || { rm -f -- "$oldtmp"; return 1; }
    else
        (umask 022; set -o noclobber; : > "$SYSCTL_FILE") || return 1
        created=1
    fi
    if policy_tool kv-apply "$SYSCTL_FILE" "$key=$val" >>"$LOG_FILE" 2>&1 && sysctl -w "$key=$val" >>"$LOG_FILE" 2>&1; then
        [[ -z $oldtmp ]] || rm -f -- "$oldtmp"
        return 0
    fi
    log_error "sysctl $key: не удалось применить; восстановление файла конфигурации"
    if (( created )); then rm -f -- "$SYSCTL_FILE" || log_error 'не удалось удалить новый файл sysctl';
    else mv -f -- "$oldtmp" "$SYSCTL_FILE" || log_error "не удалось восстановить файл из $oldtmp"; fi
    return 1
}
