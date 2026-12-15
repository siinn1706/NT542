# shellcheck shell=bash
# CIS 7.1.1 (L1, Automated) - Ensure permissions on /etc/passwd are configured
# File nay chua ham cham (audit) cua muc 7.1.1; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi /etc/passwd thuoc root:root, quyen 0644 hoac chat hon.
# Logic chung o perm_ok (common/lib.sh).
audit_7_1_1() { perm_ok /etc/passwd 644; }
