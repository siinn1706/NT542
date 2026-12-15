# shellcheck shell=bash
# CIS 1.1.1.3 (L1, Automated) - Ensure hfs kernel module is not available
# File nay chua ham cham (audit) cua muc 1.1.1.3; playbooks/cis.sh nap tat ca file trong thu muc.

# Module hfs PASS khi: khong co trong kernel (hoac la builtin), hoac khong dang nap,
# co "blacklist hfs" va "install hfs /bin/false|true" trong modprobe --showconfig.
# Logic chung o mod_off (common/lib.sh).
audit_1_1_1_3() { mod_off hfs; }
