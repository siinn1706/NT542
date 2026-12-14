#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 7.1.2 - Sua quyen /etc/passwd- ve root:root, 0644 hoac chat hon
# Backup file goc truoc khi sua; ho tro DRY_RUN.
# =============================================================================
# CIS 7.1.2 - Ensure permissions on /etc/passwd- are configured (remediation)

# Che do an toan cua bash
set -euo pipefail
export LC_ALL=C

# Ho tro chay thu: DRY_RUN=1 hoac --dry-run -> chi in ra se lam gi, khong sua
DRY_RUN="${DRY_RUN:-0}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        *)
            echo "Usage: $0 [--dry-run]" >&2
            exit 2
            ;;
    esac
done

# Cac bien cho phep test ghi de; backup luu o /var/backups/cis-member3/<run_id>/
target="${CIS_TARGET_FILE:-/etc/passwd-}"
expect_uid="${CIS_EXPECT_UID:-0}"
expect_gid="${CIS_EXPECT_GID:-0}"
backup_root="${CIS_BACKUP_DIR:-/var/backups/cis-member3}"
run_id="${CIS_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"

stat_rc=0
# Doc quyen hien tai (giong audit), loi -> exit 2
stat_out=$(stat -Lc '%a %u %g %F' -- "$target" 2>&1) || stat_rc=$?
if [[ "$stat_rc" -ne 0 ]]; then
    if [[ "$stat_out" == *"No such file or directory"* && ! -L "$target" ]]; then
        parent_dir=$(dirname -- "$target")
        if [[ -d "$parent_dir" && -x "$parent_dir" ]]; then
            echo "Target $target does not exist (compliant per CIS 7.1.2); no changes needed"
            exit 0
        fi
        echo "Unable to stat $target: parent directory inaccessible" >&2
        exit 2
    elif [[ -L "$target" ]]; then
        echo "Broken symlink: $target" >&2
        exit 2
    else
        echo "Unable to stat $target: $stat_out" >&2
        exit 2
    fi
fi

read -r mode uid gid ftype <<< "$stat_out"
if [[ "$ftype" != "regular file" && "$ftype" != "regular empty file" ]]; then
    echo "Not a regular file: $target ($ftype)" >&2
    exit 2
fi

# Duong dan that (neu la symlink) -> sua dung file goc
real_target=$(readlink -f -- "$target") || {
    echo "Unable to resolve $target" >&2
    exit 2
}

# Xac dinh can sua quyen (co bit cam 7133) va/hoac can sua owner
bad_mode=0
(( (8#$mode & 8#7133) != 0 )) && bad_mode=1
bad_owner=0
[[ "$uid" != "$expect_uid" || "$gid" != "$expect_gid" ]] && bad_owner=1

# Da dat -> khong lam gi (idempotent)
if (( bad_mode == 0 && bad_owner == 0 )); then
    echo "Already compliant: $target (Mode=$mode, UID=$uid, GID=$gid); no changes needed"
    exit 0
fi

# Quyen moi = quyen cu AND 0644: CHI BO bit thua, khong cap them quyen.
# Vi du 0666 -> 0644, 0600 giu nguyen 0600
new_dec=$(( 8#$mode & 8#0644 ))
new_chmod=$(printf '%05o' "$new_dec")

# Ten file backup: duong dan doi '/' thanh '_' (etc_passwd); neu trung
# ten thi them hau to .2, .3... de khong ghi de backup cu
backup_dir="${backup_root}/${run_id}"
flat_name="${real_target#/}"
flat_name="${flat_name//\//_}"
[[ -n "$flat_name" ]] || flat_name="passwd-"

candidate="${backup_dir}/${flat_name}"
if [[ -e "$candidate" ]]; then
    idx=2
    while [[ -e "${candidate}.${idx}" ]]; do
        ((idx++))
    done
    backup_path="${candidate}.${idx}"
else
    backup_path="$candidate"
fi

# Che do chay thu: in hanh dong roi thoat
if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] backup $real_target -> $backup_path"
    (( bad_owner == 1 )) && echo "[dry-run] chown ${expect_uid}:${expect_gid} $real_target"
    (( bad_mode == 1 )) && echo "[dry-run] chmod $new_chmod $real_target (from $mode)"
    exit 0
fi

# Sua file trong /etc bat buoc root
if [[ "$real_target" == /etc/* && $EUID -ne 0 ]]; then
    echo "Must run as root to modify $real_target" >&2
    exit 2
fi

# Tao thu muc backup quyen 0700, chu root (chi root doc duoc ban sao)
if [[ ! -d "$backup_root" ]]; then
    mkdir -p -- "$backup_root"
    chmod 0700 -- "$backup_root"
    [[ $EUID -eq 0 ]] && chown 0:0 -- "$backup_root"
fi

mkdir -p -- "$backup_dir"
chmod 0700 -- "$backup_dir"
[[ $EUID -eq 0 ]] && chown 0:0 -- "$backup_dir"

# Backup file goc (giu quyen/owner) + ghi metadata.log (quyen, uid, gid cu)
cp -a -- "$real_target" "$backup_path"

meta_file="${backup_dir}/metadata.log"
printf 'timestamp=%s rule=7.1.2 source=%s backup=%s mode=%s uid=%s gid=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$real_target" "$backup_path" \
    "$mode" "$uid" "$gid" >> "$meta_file"
chmod 0600 -- "$meta_file"
[[ $EUID -eq 0 ]] && chown 0:0 -- "$meta_file"

# Ap dung sua: chown root:root va/hoac chmod quyen moi
if (( bad_owner == 1 )); then
    chown "${expect_uid}:${expect_gid}" -- "$real_target"
fi
if (( bad_mode == 1 )); then
    chmod "$new_chmod" -- "$real_target"
fi

# Doc lai de in ket qua truoc -> sau (Ansible audit lai lan nua de xac nhan)
final_stat=$(stat -Lc '%a %u %g' -- "$real_target")
read -r final_mode final_uid final_gid <<< "$final_stat"

echo "Updated $target: Mode=${mode}->${final_mode}, UID=${uid}->${final_uid}, GID=${gid}->${final_gid} (backup: $backup_dir)"
exit 0
