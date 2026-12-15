# shellcheck shell=bash
# CIS 1.5.2 (L2, Automated) - Ensure fs.protected_symlinks is configured
# File nay chua ham cham (audit) cua muc 1.5.2; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi fs.protected_symlinks = 1 khi dang chay va trong file sysctl duoc nap sau cung.
# Logic chung o sysctl_ok (common/lib.sh).
audit_1_5_2() { sysctl_ok fs.protected_symlinks 1; }
