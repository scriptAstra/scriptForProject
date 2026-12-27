network_ufw_read() {
    # Astra Linux documents astra-ufw-control as the supported interface.
    # Its is-enabled result is authoritative; `ufw status` remains useful for
    # reviewing the actual rules and default policy below.
    local astra_cmd=astra-ufw-control state
    state=$(astra_control_read) || return 1
    case $state in enabled) echo active;; disabled) echo inactive;; *) return 1;; esac
}
network_ufw_apply() {
    # Changing firewall rules may cut off remote administration.
    # Only permit activation with explicit consent and verified VM console.
    [[ ${ENABLE_FIREWALL_APPLY:-no} == yes ]] || {
        log_warn 'UFW: для применения требуется ENABLE_FIREWALL_APPLY=yes в root-owned reference.conf'
        return 1
    }
    [[ ${VM_CONSOLE_CONFIRMED:-no} == yes ]] || {
        log_warn 'UFW: не подтвержден доступ к консоли ВМ (VM_CONSOLE_CONFIRMED=yes)'
        return 1
    }
    command -v astra-ufw-control >/dev/null 2>&1 || { log_error 'astra-ufw-control отсутствует'; return 1; }
    command -v ufw >/dev/null 2>&1 || { log_error 'ufw отсутствует; нельзя проверить правила'; return 1; }
    (( ${#POLICY_FIREWALL_RULES[@]} )) || { log_error "POLICY_FIREWALL_RULES не задан"; return 1; }
    backup_file /etc/ufw/user.rules || return 1
    backup_file /etc/ufw/user6.rules || return 1
    # Do not invent an allow rule for an unknown SSH port; operator must inspect rules.
    [[ ${FIREWALL_RULES_REVIEWED:-no} == yes ]] || return 1
    astra-ufw-control enable >/dev/null
}
module_network_run() {
    local advice='Проверьте используемый межсетевой экран, согласуйте разрешённые соединения и доступ к консоли ВМ. Для включения UFW через astra-ufw-control нужны ENABLE_FIREWALL_APPLY=yes, VM_CONSOLE_CONFIRMED=yes и FIREWALL_RULES_REVIEWED=yes; проверьте также фактические правила и политику по умолчанию.'
    # The reference specifically targets UFW. It is not a universal firewall compliance check.
    if (( ${#POLICY_FIREWALL_RULES[@]} )); then
        probe_reviewed "${ENABLE_FIREWALL_APPLY:-no}" XLSX-205 'Состояние UFW' active network_ufw_read network_ufw_apply "$advice" auto
    else
        result_add 'XLSX-205' REVIEW 'Состояние UFW: применение ожидает утверждённых правил' 'astra-ufw-control' 'active' "$(network_ufw_read 2>/dev/null || echo неизвестно)" 'Сначала заполнить POLICY_FIREWALL_RULES и проверить доступ по SSH/NTP/DNS; без списка правил firewall не включается.'
    fi
    network_extra_run
    astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'СЕТ-07' astra-noautonet-control enabled
    if (( ${#POLICY_WIRELESS_BLACKLIST[@]} )); then
        local driver
        for driver in "${POLICY_WIRELESS_BLACKLIST[@]}"; do
            if [[ ! $driver =~ ^[A-Za-z0-9_-]+$ ]]; then result_add 'СЕТ-11' ERROR 'некорректное имя драйвера'; continue; fi
            probe "СЕТ-11-$driver" "Blacklist и отсутствие загруженного модуля $driver" yes "wireless_blacklist_read $driver" 'Согласовать аппаратную конфигурацию; не выгружать драйвер автоматически.'
        done
    else
        if wireless_hardware_present; then
            result_add 'СЕТ-11' REVIEW 'Список беспроводных драйверов не задан' 'modprobe blacklist' 'драйверы ненужных беспроводных устройств внесены в blacklist' 'не определено' 'Проверить оборудование и утвердить перечень драйверов; не отключать произвольные модули.'
        else
            result_add 'СЕТ-11' PASS 'Беспроводные модули: неприменимо' 'Wi-Fi/Bluetooth' 'беспроводное оборудование отсутствует' 'оборудование не обнаружено' 'На виртуальной машине беспроводной адаптер не обнаружен; при переносе на физическую ВС проверить заново.'
        fi
    fi
}

network_default_read() {
    local out
    out=$(LC_ALL=C ufw status verbose 2>/dev/null) || return 1
    [[ $out == *'Status: active'* ]] || { echo inactive; return; }
    sed -nE 's/^Default: ([^ ]+) \(incoming\), ([^ ]+) \(outgoing\).*/\1 incoming; \2 outgoing/p' <<< "$out"
}
network_defaults_apply() {
    [[ ${ENABLE_FIREWALL_APPLY:-no} == yes && ${VM_CONSOLE_CONFIRMED:-no} == yes && ${FIREWALL_RULES_REVIEWED:-no} == yes ]] || return 1
    (( ${#POLICY_FIREWALL_RULES[@]} )) || { log_error 'POLICY_FIREWALL_RULES не задан'; return 1; }
    [[ $(network_rules_read) == approved ]] || { log_error 'фактические правила UFW не совпадают с согласованным перечнем'; return 1; }
    backup_file /etc/default/ufw && backup_file /etc/ufw/ufw.conf && backup_file /etc/ufw/user.rules && backup_file /etc/ufw/user6.rules || return 1
    ufw default deny incoming && ufw default deny outgoing
}
network_rules_read() {
    local actual expected
    actual=$(LC_ALL=C ufw status numbered 2>/dev/null) || return 1
    [[ $actual == *'Status: active'* ]] || { echo inactive; return; }
    actual=$(sed -nE 's/^\[[[:space:]]*[0-9]+\][[:space:]]*(.*)$/\1/p' <<< "$actual" | sed -E 's/[[:space:]]+/ /g; s/ +$//' | LC_ALL=C sort)
    expected=$(printf '%s\n' "${POLICY_FIREWALL_RULES[@]}" | sed -E 's/[[:space:]]+/ /g; s/ +$//' | LC_ALL=C sort)
    [[ -n $actual && $actual == "$expected" ]] && echo approved || printf 'расхождение с согласованным перечнем; фактических правил: %s\n' "$(grep -c . <<< "$actual")"
}
network_extra_run() {
    local i=0 key want item
    for item in 'net.ipv4.ip_forward|0' 'net.ipv4.conf.all.accept_redirects|0' 'net.ipv4.conf.all.secure_redirects|0' 'net.ipv4.conf.all.send_redirects|0' 'net.ipv4.conf.all.rp_filter|1' 'net.ipv4.conf.default.rp_filter|1'; do
        IFS='|' read -r key want <<< "$item"
        ((i+=1))
        req_reviewed "${ENABLE_NETWORK_SYSCTL_APPLY:-no}" "СЕТ-0$i" "sysctl $key" "kernel_sysctl_check $key $want" "kernel_sysctl_apply $key $want" "$key" "$want" "sysctl -n $key" 'Настройка по таблице 8; проверить влияние на маршрутизацию и сохранение после перезагрузки.'
    done
    if (( ${#POLICY_FIREWALL_RULES[@]} )); then
        probe 'СЕТ-10' 'Исключения UFW' approved network_rules_read 'Сверить точные правила с перечнем организации; не добавлять и не удалять правила без проверки SSH/NTP/DNS и консоли.'
        probe_reviewed "${ENABLE_FIREWALL_APPLY:-no}" 'СЕТ-09' 'Политика UFW по умолчанию' 'deny incoming; deny outgoing' network_default_read network_defaults_apply 'Только после проверки согласованных исключений и консоли.' auto
    else
        result_add 'СЕТ-10' REVIEW 'Исключения UFW не заданы' 'UFW rules' 'SSH/2222 только с адресов администрирования; NTP/123 и DNS/53 к серверам организации' 'POLICY_FIREWALL_RULES пуст' 'Внести адреса из сетевого регламента. До этого firewall не включать, чтобы не потерять доступ и сетевые службы.'
        result_add 'СЕТ-09' REVIEW 'Политика UFW по умолчанию: ожидает утверждённых исключений' 'ufw default' 'deny incoming; deny outgoing' "$(network_default_read 2>/dev/null || echo неизвестно)" 'После заполнения POLICY_FIREWALL_RULES применить default deny и повторить аудит.'
    fi
}

wireless_blacklist_read() {
    local driver=$1 config
    config=$(modprobe -c 2>/dev/null) || return 1
    if grep -Eq "^blacklist[[:space:]]+$driver([[:space:]]|$)" <<< "$config" && [[ ! -d /sys/module/${driver//-/_} ]]; then echo yes; else echo no; fi
}

wireless_hardware_present() {
    [[ -d /sys/class/net ]] || return 1
    local n
    for n in /sys/class/net/*; do
        [[ -e $n/wireless ]] && return 0
    done
    command -v iw >/dev/null 2>&1 && iw dev 2>/dev/null | grep -q '^phy#' && return 0
    return 1
}
