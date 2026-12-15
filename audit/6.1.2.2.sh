# shellcheck shell=bash
# CIS 6.1.2.2 (L1, Automated) - Ensure rsyslog service is enabled and active
# File nay chua ham cham (audit) cua muc 6.1.2.2; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.2.2: rsyslog enabled va active.
audit_6_1_2_2() {
    local en ac
    en=$(systemctl is-enabled rsyslog 2>/dev/null) ac=$(systemctl is-active rsyslog 2>/dev/null)
    DETAIL="rsyslog ${en:-?}/${ac:-?}"
    [[ $en == enabled && $ac == active ]]
}
