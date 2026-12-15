# shellcheck shell=bash
# CIS 5.4.3.1 (L2, Automated) - Ensure nologin is not listed in /etc/shells
# File nay chua ham sua (remediation) cua muc 5.4.3.1; playbooks/cis.sh nap tat ca file trong thu muc.

# 5.4.3.1: xoa moi dong chua nologin trong /etc/shells (sao luu truoc).
fix_5_4_3_1() {
    backup /etc/shells
    sed -i '/nologin/d' /etc/shells
}
