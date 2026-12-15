# shellcheck shell=bash
# Chuong 3 - sua.

# 3.1.1 (Manual): CIS chi yeu cau xac dinh trang thai IPv6, khong co viec sua.
fix_3_1_1() { DETAIL="chi xac dinh trang thai, khong sua"; return 0; }

# 3.3.1.1-3: dat forwarding = 0 vao /etc/sysctl.d/60-ipv4_sysctl.conf.
# ip_forward va conf.all.forwarding la cung mot cong tac trong kernel, nen comment ca dong
# dat sai khoa kia. Docker mac dinh bat lai ip_forward khi khoi dong, nen dat
# "ip-forward": false trong /etc/docker/daemon.json (ly do 3.3.1.x FAIL ngay 14/12).
fix_3_3_1_1() {
    docker_ipforward_off || return 2
    sysctl_set net.ipv4.ip_forward 0 net.ipv4.conf.all.forwarding
}
fix_3_3_1_2() {
    docker_ipforward_off || return 2
    sysctl_set net.ipv4.conf.all.forwarding 0 net.ipv4.ip_forward
}
fix_3_3_1_3() { sysctl_set net.ipv4.conf.default.forwarding 0; }
