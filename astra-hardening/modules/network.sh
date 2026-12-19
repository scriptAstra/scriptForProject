network_ufw_read() {
    local out
    if ! command -v ufw >/dev/null 2>&1; then printf 'not-installed\n'; return; fi
    out=$(LC_ALL=C ufw status 2>/dev/null) || return 1
    awk '/^Status:/ {print $2; found=1; exit} END {if (!found) exit 1}' <<< "$out"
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
    command -v ufw >/dev/null 2>&1 || return 1
    (( ${#POLICY_FIREWALL_RULES[@]} )) || { log_error "POLICY_FIREWALL_RULES не задан"; return 1; }
    backup_file /etc/ufw/user.rules || return 1
    backup_file /etc/ufw/user6.rules || return 1
    # Do not invent an allow rule for an unknown SSH port; operator must inspect rules.
    [[ ${FIREWALL_RULES_REVIEWED:-no} == yes ]] || return 1
    ufw --force enable >/dev/null
}
module_network_run() {
    local advice='Проверьте используемый межсетевой экран, согласуйте разрешённые соединения и доступ к консоли ВМ. Для включения UFW нужны ENABLE_FIREWALL_APPLY=yes, VM_CONSOLE_CONFIRMED=yes и FIREWALL_RULES_REVIEWED=yes; проверьте также сами правила.'
    # The reference specifically targets UFW. It is not a universal firewall compliance check.
    probe_reviewed "${ENABLE_FIREWALL_APPLY:-no}" XLSX-205 'Состояние UFW' active network_ufw_read network_ufw_apply "$advice" auto
    network_extra_run
    astra_rule "${ENABLE_ASTRA_CONTROLS_APPLY:-no}" 'СЕТ-07' astra-noautonet-control enabled
    if (( ${#POLICY_WIRELESS_BLACKLIST[@]} )); then
        local driver
        for driver in "${POLICY_WIRELESS_BLACKLIST[@]}"; do
            if [[ ! $driver =~ ^[A-Za-z0-9_-]+$ ]]; then result_add 'СЕТ-11' ERROR 'некорректное имя драйвера'; continue; fi
            probe "СЕТ-11-$driver" "Blacklist и отсутствие загруженного модуля $driver" yes "wireless_blacklist_read $driver" 'Согласовать аппаратную конфигурацию; не выгружать драйвер автоматически.'
        done
    else req_skip 'СЕТ-11' 'Беспроводные модули' 'список драйверов зависит от оборудования'; fi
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
        req_skip 'СЕТ-10' 'Исключения UFW' 'POLICY_FIREWALL_RULES не задан'
        probe 'СЕТ-09' 'Политика UFW по умолчанию' 'deny incoming; deny outgoing' network_default_read 'Сначала согласовать правила SSH/NTP/DNS и заполнить POLICY_FIREWALL_RULES.'
    fi
}

wireless_blacklist_read() {
    local driver=$1 config
    config=$(modprobe -c 2>/dev/null) || return 1
    if grep -Eq "^blacklist[[:space:]]+$driver([[:space:]]|$)" <<< "$config" && [[ ! -d /sys/module/${driver//-/_} ]]; then echo yes; else echo no; fi
}
