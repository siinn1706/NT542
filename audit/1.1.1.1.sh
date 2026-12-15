# shellcheck shell=bash
# CIS 1.1.1.1 (L1, Automated) - Ensure cramfs kernel module is not available
# File nay chua ham cham (audit) cua muc 1.1.1.1; playbooks/cis.sh nap tat ca file trong thu muc.

# Module cramfs PASS khi: khong co trong kernel (hoac la builtin), hoac khong dang nap,
# co "blacklist cramfs" va "install cramfs /bin/false|true" trong modprobe --showconfig.
# Logic chung o mod_off (common/lib.sh).
audit_1_1_1_1() { mod_off cramfs; }
