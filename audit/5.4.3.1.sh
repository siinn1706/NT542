# shellcheck shell=bash
# CIS 5.4.3.1 (L2, Automated) - Ensure nologin is not listed in /etc/shells
# File nay chua ham cham (audit) cua muc 5.4.3.1; playbooks/cis.sh nap tat ca file trong thu muc.

# 5.4.3.1: /etc/shells khong co dong (chua comment) nao chua /nologin.
audit_5_4_3_1() {
    local bad
    bad=$(grep -Ps '^\h*([^#\n\r]+)?/nologin\b' /etc/shells)
    [[ -z $bad ]] && { DETAIL="khong co nologin"; return 0; }
    DETAIL="co: $(paste -sd' ' <<< "$bad")"; return 1
}
