time_sync_read() {
    command -v timedatectl >/dev/null 2>&1 || return 1
    timedatectl show -p NTPSynchronized --value
}
time_ntp_enabled_read() {
    local out
    out=$(timedatectl show -p NTP --value 2>/dev/null) || return 1
    printf '%s\n' "$out"
}
time_ntp_enable() {
    # ВРМ-02 is independent from ВРМ-01: enable the existing NTP client
    # configuration without inventing or replacing the organization's server.
    timedatectl set-ntp true
}
module_time_run() {
    probe_reviewed "${ENABLE_TIME_APPLY:-no}" TIME-NTP 'Включена сетевая синхронизация времени' yes time_ntp_enabled_read time_ntp_enable \
        'Таблица 9, ВРМ-02: timedatectl set-ntp true. Источник организации проверяется отдельно по ВРМ-01.' auto
    probe XLSX-260 'Часы синхронизированы с источником времени' yes time_sync_read \
         'Убедитесь в доступности утверждённого NTP-источника; синхронизация не гарантируется одной командой timedatectl set-ntp true. Учитывайте задержку после включения.'
    probe_reviewed "${ENABLE_TIME_APPLY:-no}" 'ВРМ-04' 'RTC хранит UTC' no time_rtc_read time_rtc_apply 'Проверить влияние изменения аппаратных часов на журналирование.' auto
    if [[ -n ${POLICY_TIMEZONE:-} ]]; then
        probe_reviewed "${ENABLE_TIME_APPLY:-no}" 'ВРМ-03' 'Единый часовой пояс' "$POLICY_TIMEZONE" time_zone_read time_zone_apply 'Часовой пояс должен быть согласован организацией.' auto
    else
        result_add 'ВРМ-03' REVIEW 'Часовой пояс не задан в эталоне' 'timedatectl' 'значение из утверждённого профиля организации' "$(time_zone_read 2>/dev/null || echo неизвестно)" 'Указать часовой пояс в config/reference.conf; программа не подменяет эталон текущим значением системы.'
    fi
    if [[ -n ${POLICY_NTP_SERVER:-} ]]; then
        probe 'ВРМ-01' 'Текущий источник времени' "$POLICY_NTP_SERVER" time_source_read 'Настроить утверждённый сервер штатным механизмом chrony/systemd-timesyncd; проверить источник после синхронизации.'
    else
        result_add 'ВРМ-01' REVIEW 'Доверенный сервер времени не задан' 'NTP source' 'адрес из эталона организации' "$(time_source_read 2>/dev/null || echo неизвестно)" 'Указать утверждённый NTP-адрес в config/reference.conf; не принимать неизвестный публичный сервер за доверенный.'
    fi
    result_add 'ВРМ-05' REVIEW 'Периодичность синхронизации времени' 'fly-admin-time' 'не реже одного раза в 6 часов' 'требуется ручная проверка' 'Проверить расширенные настройки fly-admin-time согласно таблице 9.'
}

time_rtc_read() { timedatectl show -p LocalRTC --value; }
time_rtc_apply() { timedatectl set-local-rtc 0; }
time_zone_read() { timedatectl show -p Timezone --value; }
time_zone_apply() {
    timedatectl list-timezones | grep -Fxq -- "$POLICY_TIMEZONE" || return 1
    timedatectl set-timezone "$POLICY_TIMEZONE"
}
time_source_read() {
    local source
    source=$(timedatectl show-timesync -p ServerName --value 2>/dev/null) || source=''
    if [[ -z $source ]] && command -v chronyc >/dev/null; then
        source=$(chronyc -n sources 2>/dev/null | awk '$1=="^*"{print $2; exit}') || return 1
    fi
    [[ -n $source ]] && printf '%s\n' "$source" || echo 'нет подтверждённого источника'
}

