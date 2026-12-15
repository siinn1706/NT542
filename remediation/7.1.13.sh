# shellcheck shell=bash
# CIS 7.1.13 (L1, Manual) - Ensure SUID and SGID files are reviewed
# File nay chua ham sua (remediation) cua muc 7.1.13; playbooks/cis.sh nap tat ca file trong thu muc.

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
