# shellcheck shell=bash
# Chuong 7 - sua.

# Lenh remediation CIS cho file tai khoan: chmod u-x,go-wx; chown root:root. Quyen cu vao perms.txt.
fix_account_file() {
    install -d -m 700 "$BACKUP_ROOT" && stat -c '%a %U %G %n' "$1" >> "$BACKUP_ROOT/perms.txt"
    chmod u-x,go-wx "$1" && chown root:root "$1"
}

fix_7_1_1() { fix_account_file /etc/passwd; }
fix_7_1_2() { fix_account_file /etc/passwd-; }
fix_7_1_3() { fix_account_file /etc/group; }

# 7.1.13 (Manual): bo bit SUID/SGID cua file khong thuoc goi nao (UNOWNED).
# File thuoc goi nhung bi sua (MODIFIED) chi bao lai de nguoi xem xet, khong dong vao.
fix_7_1_13() {
    local table f modified
    table=$(suid_table)
    install -d -m 700 "$BACKUP_ROOT" && echo "$table" > "$BACKUP_ROOT/7.1.13-before.csv"
    while IFS=, read -r f _; do
        chmod u-s,g-s "$f" || { DETAIL="khong bo duoc bit tren $f"; return 2; }
    done < <(grep ',UNOWNED$' <<< "$table")
    modified=$(grep ',MODIFIED$' <<< "$table" | cut -d, -f1 | paste -sd' ')
    [[ -z $modified ]] || { DETAIL="file cua goi bi sua, can xem tay: $modified"; return 2; }
}
