# shellcheck shell=bash
# CIS 1.2.1.4 (L1, Automated) - Ensure access to /etc/apt/trusted.gpg.d directory is configured
# File nay chua ham sua (remediation) cua muc 1.2.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# 1.2.1.4: chown root:root, chmod u=rwx,g=rx,o=rx (lenh remediation CIS). Sao luu quyen cu.
fix_1_2_1_4() {
    local d=/etc/apt/trusted.gpg.d
    install -d -m 700 "$BACKUP_ROOT" && stat -c '%a %U %G %n' "$d" >> "$BACKUP_ROOT/perms.txt"
    chown root:root "$d" && chmod u=rwx,g=rx,o=rx "$d"
}
