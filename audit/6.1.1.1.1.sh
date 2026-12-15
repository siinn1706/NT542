# shellcheck shell=bash
# CIS 6.1.1.1.1 (L1, Automated) - Ensure journald service is active
# File nay chua ham cham (audit) cua muc 6.1.1.1.1; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.1.1.1: systemd-journald da nap va dang active.
audit_6_1_1_1_1() {
    local st
    st=$(systemctl is-active systemd-journald.service 2>/dev/null)
    DETAIL="systemd-journald $st"
    [[ $st == active ]]
}
