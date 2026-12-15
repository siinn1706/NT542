# shellcheck shell=bash
# CIS 1.5.2 (L2, Automated) - Ensure fs.protected_symlinks is configured
# File nay chua ham sua (remediation) cua muc 1.5.2; playbooks/cis.sh nap tat ca file trong thu muc.

# Ghi fs.protected_symlinks = 1 vao /etc/sysctl.d/60-fs_sysctl.conf, comment dong dat sai o file khac,
# roi sysctl --system. Logic chung o sysctl_set (common/lib.sh).
fix_1_5_2() { sysctl_set fs.protected_symlinks 1; }
