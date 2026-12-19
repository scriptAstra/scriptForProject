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
    [[ -n ${POLICY_NTP_SERVER:-} && ${NTP_SOURCE_REVIEWED:-no} == yes ]] || return 1
    timedatectl set-ntp true
}
module_time_run() {
    # Standard ВРМ-01: no automatic use of unapproved NTP sources.
    local ntp_approval=${ENABLE_TIME_APPLY:-no}
    if [[ -z ${POLICY_NTP_SERVER:-} || ${NTP_SOURCE_REVIEWED:-no} != yes ]]; then
        ntp_approval=no
    fi
    probe_reviewed "$ntp_approval" TIME-NTP 'Включена сетевая синхронизация времени' yes time_ntp_enabled_read time_ntp_enable \
        'Укажите согласованный POLICY_NTP_SERVER и подтвердите уже настроенные источники NTP_SOURCE_REVIEWED=yes; без них не включать NTP автоматически.' auto
    probe XLSX-260 'Часы синхронизированы с источником времени' yes time_sync_read \
         'Убедитесь в доступности утверждённого NTP-источника; синхронизация не гарантируется одной командой timedatectl set-ntp true. Учитывайте задержку после включения.'
    probe_reviewed "${ENABLE_TIME_APPLY:-no}" 'ВРМ-04' 'RTC хранит UTC' no time_rtc_read time_rtc_apply 'Проверить влияние изменения аппаратных часов на журналирование.' auto
    if [[ -n ${POLICY_TIMEZONE:-} ]]; then
        probe_reviewed "${ENABLE_TIME_APPLY:-no}" 'ВРМ-03' 'Единый часовой пояс' "$POLICY_TIMEZONE" time_zone_read time_zone_apply 'Часовой пояс должен быть согласован организацией.' auto
    else req_skip 'ВРМ-03' 'Часовой пояс' 'POLICY_TIMEZONE не задан'; fi
    if [[ -n ${POLICY_NTP_SERVER:-} ]]; then
        probe 'ВРМ-01' 'Текущий источник времени' "$POLICY_NTP_SERVER" time_source_read 'Настроить утверждённый сервер штатным механизмом chrony/systemd-timesyncd; проверить источник после синхронизации.'
    else req_skip 'ВРМ-01' 'Доверенный сервер времени' 'POLICY_NTP_SERVER не задан'; fi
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

