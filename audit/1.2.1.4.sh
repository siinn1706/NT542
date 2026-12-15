# shellcheck shell=bash
# CIS 1.2.1.4 (L1, Automated) - Ensure access to /etc/apt/trusted.gpg.d directory is configured
# File nay chua ham cham (audit) cua muc 1.2.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi /etc/apt/trusted.gpg.d thuoc root:root, quyen 0755 hoac chat hon.
# Logic chung o perm_ok (common/lib.sh).
audit_1_2_1_4() { perm_ok /etc/apt/trusted.gpg.d 755; }
