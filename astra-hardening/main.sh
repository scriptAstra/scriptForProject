#!/usr/bin/env bash
set -o pipefail

BASE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUN_ID="$(date +%Y%m%d_%H%M%S)_$$"
umask 077
MODE=check
FORCE_OS=0
VERBOSE=0
EXPORT=0
SELECTED_MODULES=""
CONFIG_FILE="$BASE_DIR/config/reference.conf"
LOG_DIR=${LOG_DIR:-/var/log/astra-hardening}
BACKUP_ROOT=${BACKUP_ROOT:-/var/backups/astra-hardening}
CURRENT_MODULE=main
PROJECT_VERSION=2026.12.27-rc6
CONSOLE_ATTESTED=0


usage() {
    cat <<USAGE
Использование: $0 [-a] [-C] [-c файл] [-m модули] [-f] [-v] [-e] [-l] [-h]
  -a        применять изменения (по умолчанию только проверка)
  -C        подтвердить проверенный доступ к локальной консоли и восстановлению для этого запуска
  -c файл   файл эталонной конфигурации
  -m список модули через запятую
  -f        не проверять тип ОС
  -e        выгрузить отчёты CSV и PDF
  -v        подробный вывод
  -l        список модулей
  -h        справка
USAGE
}

list_modules() {
    local f
    for f in "$BASE_DIR"/modules/*.sh; do basename "$f" .sh; done
}

parse_args() {
    local opt
    while getopts ":c:m:aCfvelh" opt; do
        case $opt in
            c) CONFIG_FILE=$OPTARG ;;
            m) SELECTED_MODULES=$OPTARG ;;
            a) MODE=apply ;;
            C) CONSOLE_ATTESTED=1 ;;
            f) FORCE_OS=1 ;;
            v) VERBOSE=1 ;;
            e) EXPORT=1 ;;
            l) list_modules; exit 0 ;;
            h) usage; exit 0 ;;
            *) usage >&2; exit 2 ;;
        esac
    done
    shift $((OPTIND-1))
    (( $# == 0 )) || { usage >&2; exit 2; }
}

run_module() {
    local m=$1 file="$BASE_DIR/modules/$1.sh"
    if [[ ! $m =~ ^[a-z][a-z0-9_]*$ ]]; then
        CURRENT_MODULE=main
        result_add MODULE ERROR "недопустимое имя модуля"
        return 1
    fi
    CURRENT_MODULE=$m
    if [[ ! -r $file ]]; then
        log_error "модуль не найден: $m"
        result_add "$m" ERROR "модуль не найден"
        return 1
    fi
    # shellcheck source=/dev/null
    source "$file" || { result_add "$m" ERROR "не удалось загрузить модуль"; return 1; }
    if ! declare -F "module_${m}_run" >/dev/null; then
        log_error "в модуле $m нет module_${m}_run"
        result_add "$m" ERROR "нет точки входа"
        return 1
    fi
    log_info "модуль: $m (режим: $MODE)"
    "module_${m}_run"
}

main() {
    local modules m start_seconds=$SECONDS
    parse_args "$@"
    (( EUID == 0 )) || { echo 'требуются права root' >&2; exit 2; }
    # Refuse writable project paths before loading administrator-side libraries.
    CONFIG_FILE=$(realpath -s -- "$CONFIG_FILE") || exit 2
    # The bootstrap itself must be installed by the administrator in a trusted directory.
    local p f owner mode
    for f in "$BASE_DIR" "$BASE_DIR/lib" "$BASE_DIR/lib/preflight.sh"; do
        p=$f
        while :; do
            [[ -e $p && ! -L $p ]] || { echo "небезопасный путь: $p" >&2; exit 2; }
            read -r owner mode < <(stat -c '%u %a' -- "$p") || exit 2
            [[ $owner == 0 && $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || { echo "небезопасные права: $p; установите проект в root-owned /opt" >&2; exit 2; }
            [[ $p == / ]] && break
            p=$(dirname -- "$p") || exit 2
        done
    done
    source "$BASE_DIR/lib/preflight.sh" || exit 2
    project_trusted || { echo 'исходники/конфигурация должны принадлежать root и быть защищены от записи; используйте каталог /opt' >&2; exit 2; }
    for lib in logger common config results checker probe report sysctl astra_controls; do
        source "$BASE_DIR/lib/$lib.sh" || { echo "не удалось загрузить lib/$lib.sh" >&2; exit 2; }
    done
    if [[ $MODE == apply && $FORCE_OS == 1 && ! -f /etc/astra_version ]]; then
        echo 'Режим -f вне Astra Linux разрешён только для диагностики; применение запрещено.' >&2
        exit 2
    fi
    safe_output_dir "$LOG_DIR" || { echo 'небезопасный путь к журналам; укажите защищённый каталог root' >&2; exit 2; }
    log_init || exit 2
    check_os || { log_error "ОС не определена как Astra Linux (-f для обхода)"; exit 2; }
    config_load || exit 2
    [[ $CONSOLE_ATTESTED == 1 ]] && VM_CONSOLE_CONFIRMED=yes
    resolve_policy_admin
    log_info "Astra Hardening $PROJECT_VERSION; эталон SHA-256: $(sha256sum "$CONFIG_FILE" | cut -d' ' -f1)"
    modules=${SELECTED_MODULES:-$MODULES}
    module_selection_validate "$modules" || { log_error "недопустимый/повторный модуль: $modules"; exit 2; }
    RUN_MODULES=$modules
    # Prevent overlapping runs from this installation (shared log directory).
    command -v flock >/dev/null || { log_error 'flock отсутствует'; exit 2; }
    [[ ! -L $LOG_DIR/.run.lock ]] || { log_error 'небезопасный файл блокировки'; exit 2; }
    exec 9>"$LOG_DIR/.run.lock" || exit 2
    flock -n 9 || { log_error 'уже выполняется другой запуск'; exit 2; }
    preflight_run || { log_error 'предварительная проверка не пройдена: настройки не изменялись'; exit 2; }
    if [[ $MODE == apply ]]; then safe_output_dir "$BACKUP_ROOT" || { log_error 'небезопасный/недоступный каталог резервных копий; изменения не начаты'; exit 2; }; fi
    results_init || exit 2
    local requested=$MODE final=$RESULTS_FILE phase
    if [[ $requested == apply ]]; then
        for phase in before apply; do
            RESULTS_FILE="$LOG_DIR/${phase}_$RUN_ID.tsv"
            : >"$RESULTS_FILE" || exit 2
            RESULT_COUNT=()
            MODE=check
            [[ $phase == apply ]] && MODE=apply
            for m in ${modules//,/ }; do run_module "$m"; done
        done
    fi
    MODE=check
    RESULTS_FILE=$final
    RESULT_COUNT=()
    for m in ${modules//,/ }; do run_module "$m"; done
    MODE=$requested
    RUN_ELAPSED_SECONDS=$((SECONDS-start_seconds))
    report_generate || exit 2
    if [[ $MODE == apply ]]; then comparison_generate || exit 2; fi
    if [[ $EXPORT == 1 ]]; then
        python3 "$BASE_DIR/lib/export_reports.py" "$LOG_DIR" "$RUN_ID" "$MODE" || { log_error "ошибка экспорта отчётов"; exit 2; }
    fi
    results_summary
    if [[ $MODE == apply ]]; then
        printf 'Фаза применения: '
        awk -F'\t' 'BEGIN {n=split("PASS FIXED FAIL REVIEW ERROR SKIP",s," ")} {c[$3]++} END {for(i=1;i<=n;i++) printf "%s=%d ",s[i],c[s[i]]; print ""}' "$LOG_DIR/apply_$RUN_ID.tsv"
    fi
    printf 'REVIEW — требуется согласование; SKIP — требование не подтверждено.\n'
    local total_seconds=$((SECONDS-start_seconds))
    printf 'Полное время запуска с экспортом: %s с (ПД-04).\n' "$total_seconds" | tee -a "$REPORT_FILE" || exit 2
    results_ok && { [[ $MODE != apply ]] || ! grep -q $'\tERROR\t' "$LOG_DIR/apply_$RUN_ID.tsv"; }
}

main "$@"
