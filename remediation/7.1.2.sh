# shellcheck shell=bash
# CIS 7.1.2 (L1, Automated) - Ensure permissions on /etc/passwd- are configured
# File nay chua ham sua (remediation) cua muc 7.1.2; playbooks/cis.sh nap tat ca file trong thu muc.

# Lenh CIS: chmod u-x,go-wx /etc/passwd-; chown root:root /etc/passwd-.
# Quyen cu ghi vao $BACKUP_ROOT/perms.txt. Logic chung o fix_account_file (common/lib.sh).
fix_7_1_2() { fix_account_file /etc/passwd-; }
