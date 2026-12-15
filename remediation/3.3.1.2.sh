# shellcheck shell=bash
# CIS 3.3.1.2 (L1, Automated) - Ensure net.ipv4.conf.all.forwarding is configured
# File nay chua ham sua (remediation) cua muc 3.3.1.2; playbooks/cis.sh nap tat ca file trong thu muc.

# Ghi net.ipv4.conf.all.forwarding = 0 vao /etc/sysctl.d/60-ipv4_sysctl.conf roi sysctl --system.
# Khoa nay lien ket voi net.ipv4.ip_forward (xem 3.3.1.1), nen tat Docker ip-forward va comment ca hai.
# Logic chung o docker_ipforward_off va sysctl_set (common/lib.sh).
fix_3_3_1_2() {
    docker_ipforward_off || return 2
    sysctl_set net.ipv4.conf.all.forwarding 0 net.ipv4.ip_forward
}
