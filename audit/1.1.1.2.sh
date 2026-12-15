# shellcheck shell=bash
# CIS 1.1.1.2 (L1, Automated) - Ensure freevxfs kernel module is not available
# File nay chua ham cham (audit) cua muc 1.1.1.2; playbooks/cis.sh nap tat ca file trong thu muc.

# Module freevxfs PASS khi: khong co trong kernel (hoac la builtin), hoac khong dang nap,
# co "blacklist freevxfs" va "install freevxfs /bin/false|true" trong modprobe --showconfig.
# Logic chung o mod_off (common/lib.sh).
audit_1_1_1_2() { mod_off freevxfs; }
