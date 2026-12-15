# shellcheck shell=bash
# Chuong 3 - Network.

# 3.1.1 (Manual): chi can xac dinh trang thai IPv6 (script CIS: tham so module ipv6
# va sysctl all/default.disable_ipv6). PASS khi doc duoc va ghi ro trang thai.
audit_3_1_1() {
    local ev state="enabled" scope
    ev=$(evfile 3.1.1)
    if ! grep -qs '^0' /sys/module/ipv6/parameters/disable; then
        state="disabled (kernel module)"
    elif [[ $(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null) == 1 &&
            $(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null) == 1 ]]; then
        state="disabled (sysctl)"
    fi
    {
        echo "# IPv6: $state"; echo "# /proc/cmdline"; cat /proc/cmdline
        grep -H . /proc/sys/net/ipv6/conf/*/disable_ipv6 2>/dev/null
        ip -6 addr
    } > "$ev" || { DETAIL="khong doc duoc trang thai IPv6"; return 2; }
    if [[ $state == enabled ]]; then
        scope="link-local only"
        ip -6 addr show scope global 2>/dev/null | grep -q inet6 && scope="co dia chi global"
        state="enabled, $scope"
    fi
    DETAIL="IPv6 $state"; return 0
}

# 3.3.1.1-3: forwarding IPv4 = 0 khi chay va trong file sysctl co hieu luc.
audit_3_3_1_1() { sysctl_ok net.ipv4.ip_forward 0; }
audit_3_3_1_2() { sysctl_ok net.ipv4.conf.all.forwarding 0; }
audit_3_3_1_3() { sysctl_ok net.ipv4.conf.default.forwarding 0; }
