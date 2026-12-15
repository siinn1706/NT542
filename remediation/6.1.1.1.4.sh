# shellcheck shell=bash
# CIS 6.1.1.1.4 (L1, Manual) - Ensure journald log file access is configured
# File nay chua ham sua (remediation) cua muc 6.1.1.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.1.1.4 (Manual): comment dong tmpfiles noi quyen journal; dua file journal ve 0640 (bo g+wx,
# o+rwx), thu muc bo g+w, o+w; chu root, nhom systemd-journal. Quyen cu luu vao perms.txt.
fix_6_1_1_1_4() {
    local d f n
    d=$(ls -d /var/log/journal /run/log/journal 2>/dev/null)
    # journal_tmpfiles_bad in "file:dong: noi dung"; comment dung dong do.
    while IFS=: read -r f n _; do
        backup "$f" && sed -i "${n}s/^/# CIS: /" "$f"
    done < <(journal_tmpfiles_bad)
    install -d -m 700 "$BACKUP_ROOT"
    # shellcheck disable=SC2086
    find $d -exec stat -c '%a %U %G %n' {} + >> "$BACKUP_ROOT/perms.txt"
    # shellcheck disable=SC2086
    chown -R root:systemd-journal $d && find $d -type f -exec chmod g-wx,o-rwx {} + &&
        find $d -type d -exec chmod g-w,o-w {} +
}
