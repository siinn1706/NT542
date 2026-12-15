# shellcheck shell=bash
# CIS 7.1.3 (L1, Automated) - Ensure permissions on /etc/group are configured
# File nay chua ham cham (audit) cua muc 7.1.3; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi /etc/group thuoc root:root, quyen 0644 hoac chat hon.
# Logic chung o perm_ok (common/lib.sh).
audit_7_1_3() { perm_ok /etc/group 644; }
