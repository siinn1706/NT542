# shellcheck shell=bash
# CIS 3.3.1.1 (L1, Automated) - Ensure net.ipv4.ip_forward is configured
# File nay chua ham sua (remediation) cua muc 3.3.1.1; playbooks/cis.sh nap tat ca file trong thu muc.

# Ghi net.ipv4.ip_forward = 0 vao /etc/sysctl.d/60-ipv4_sysctl.conf roi sysctl --system.
# ip_forward va conf.all.forwarding la cung mot cong tac trong kernel, nen comment ca dong dat sai khoa kia.
# Docker mac dinh bat lai ip_forward khi khoi dong, nen dat "ip-forward": false trong /etc/docker/daemon.json
# (ly do 3.3.1.x FAIL ngay 14/12). Logic chung o docker_ipforward_off va sysctl_set (common/lib.sh).
fix_3_3_1_1() {
    docker_ipforward_off || return 2
    sysctl_set net.ipv4.ip_forward 0 net.ipv4.conf.all.forwarding
}
