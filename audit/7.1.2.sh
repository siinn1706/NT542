# shellcheck shell=bash
# CIS 7.1.2 (L1, Automated) - Ensure permissions on /etc/passwd- are configured
# File nay chua ham cham (audit) cua muc 7.1.2; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi /etc/passwd- (ban sao luu) thuoc root:root, quyen 0644 hoac chat hon.
# Khong co file thi dat. Logic chung o perm_ok (common/lib.sh).
audit_7_1_2() {
    [[ -e /etc/passwd- ]] || { DETAIL="/etc/passwd- khong ton tai"; return 0; }
    perm_ok /etc/passwd- 644
}
