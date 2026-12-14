#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 5.4.3.1 - Xoa cac dong nologin khoi /etc/shells
# Backup -> ghi file moi (khong con dong nologin) vao file tam CUNG thu muc,
# giu nguyen quyen/owner -> mv de thay the nguyen tu.
# =============================================================================
# CIS 5.4.3.1 - Ensure nologin is not listed in /etc/shells (remediation)

# Che do an toan cua bash
set -euo pipefail
export LC_ALL=C

# DRY_RUN=1 hoac --dry-run: chi in ra, khong sua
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

# Duong dan file, thu muc backup, run_id (Ansible truyen CIS_RUN_ID de gom backup theo lan chay)
shells_file="${CIS_SHELLS_FILE:-/etc/shells}"
backup_root="${CIS_BACKUP_DIR:-/var/backups/cis-member3}"
run_id="${CIS_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
NOLOGIN_RE='^[[:blank:]]*[^[:blank:]#]*/nologin([[:blank:]]*(#.*)?)?$'

if [[ ! -e "$shells_file" ]]; then
    echo "File not found: $shells_file" >&2
    exit 2
fi

if [[ ! -f "$shells_file" ]]; then
    echo "Not a regular file: $shells_file" >&2
    exit 2
fi

if [[ ! -r "$shells_file" ]]; then
    echo "Unable to read $shells_file" >&2
    exit 2
fi

rc=0
# Khong co dong nologin -> khong can sua
matches=$(grep -En "$NOLOGIN_RE" "$shells_file") || rc=$?
if [[ "$rc" -eq 1 ]]; then
    echo "No nologin entries in $shells_file; no changes needed"
    exit 0
elif [[ "$rc" -gt 1 ]]; then
    echo "Unable to check $shells_file" >&2
    exit 2
fi

# Lay file that (neu /etc/shells la symlink)
real_target=$(readlink -f -- "$shells_file") || {
    echo "Unable to resolve $shells_file" >&2
    exit 2
}

if [[ ! -f "$real_target" || ! -r "$real_target" ]]; then
    echo "Unable to read resolved target: $real_target" >&2
    exit 2
fi

# Ten backup khong trung (them .2, .3... neu can)
backup_dir="${backup_root}/${run_id}"
flat_name="${real_target#/}"
flat_name="${flat_name//\//_}"
[[ -n "$flat_name" ]] || flat_name="shells"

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

# Chay thu: liet ke dong se xoa
if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] backup $real_target -> $backup_path"
    while IFS= read -r line; do
        echo "[dry-run] remove line $line from $real_target"
    done <<< "$matches"
    exit 0
fi

if [[ "$real_target" == /etc/* && $EUID -ne 0 ]]; then
    echo "Must run as root to modify $real_target" >&2
    exit 2
fi

# Thu muc backup 0700 chu root
if [[ ! -d "$backup_root" ]]; then
    mkdir -p -- "$backup_root"
    chmod 0700 -- "$backup_root"
    if [[ $EUID -eq 0 ]]; then chown 0:0 -- "$backup_root"; fi
fi

mkdir -p -- "$backup_dir"
chmod 0700 -- "$backup_dir"
if [[ $EUID -eq 0 ]]; then chown 0:0 -- "$backup_dir"; fi

# Backup + ghi metadata (quyen, uid, gid goc)
cp -a -- "$real_target" "$backup_path"

stat_meta=$(stat -c '%a %u %g' -- "$real_target")
read -r orig_mode orig_uid orig_gid <<< "$stat_meta"
meta_file="${backup_dir}/metadata.log"
printf 'timestamp=%s rule=5.4.3.1 source=%s backup=%s mode=%s uid=%s gid=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$real_target" "$backup_path" \
    "$orig_mode" "$orig_uid" "$orig_gid" >> "$meta_file"
chmod 0600 -- "$meta_file"
if [[ $EUID -eq 0 ]]; then chown 0:0 -- "$meta_file"; fi

# trap: xoa file tam neu script loi giua chung
tmp=""
cleanup() {
    if [[ -n "${tmp:-}" && -e "$tmp" ]]; then rm -f -- "$tmp"; fi
}
trap cleanup EXIT

# grep -v: giu lai moi dong TRU dong nologin; file tam nam cung thu muc de
# mv la thao tac nguyen tu (khong co luc file bi rong / viet do)
tmp=$(mktemp "$(dirname -- "$real_target")/.shells.cis.XXXXXX")
rc=0
grep -Ev "$NOLOGIN_RE" "$real_target" > "$tmp" || rc=$?
if (( rc > 1 )); then
    echo "Failed to filter $real_target" >&2
    exit 2
fi

# Copy quyen va owner tu file goc sang file moi roi thay the
chmod --reference="$real_target" -- "$tmp"
if [[ $EUID -eq 0 ]]; then
    chown --reference="$real_target" -- "$tmp"
fi
mv -f -- "$tmp" "$real_target"
tmp=""

echo "Removed nologin entries from $shells_file (backup: $backup_path)"
exit 0
