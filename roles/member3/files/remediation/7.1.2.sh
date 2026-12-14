#!/usr/bin/env bash
# CIS 7.1.2 - Ensure permissions on /etc/passwd- are configured (remediation)

set -euo pipefail
export LC_ALL=C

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

target="${CIS_TARGET_FILE:-/etc/passwd-}"
expect_uid="${CIS_EXPECT_UID:-0}"
expect_gid="${CIS_EXPECT_GID:-0}"
backup_root="${CIS_BACKUP_DIR:-/var/backups/cis-member3}"
run_id="${CIS_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"

stat_rc=0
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

real_target=$(readlink -f -- "$target") || {
    echo "Unable to resolve $target" >&2
    exit 2
}

bad_mode=0
(( (8#$mode & 8#7133) != 0 )) && bad_mode=1
bad_owner=0
[[ "$uid" != "$expect_uid" || "$gid" != "$expect_gid" ]] && bad_owner=1

if (( bad_mode == 0 && bad_owner == 0 )); then
    echo "Already compliant: $target (Mode=$mode, UID=$uid, GID=$gid); no changes needed"
    exit 0
fi

new_dec=$(( 8#$mode & 8#0644 ))
new_chmod=$(printf '%05o' "$new_dec")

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

if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] backup $real_target -> $backup_path"
    (( bad_owner == 1 )) && echo "[dry-run] chown ${expect_uid}:${expect_gid} $real_target"
    (( bad_mode == 1 )) && echo "[dry-run] chmod $new_chmod $real_target (from $mode)"
    exit 0
fi

if [[ "$real_target" == /etc/* && $EUID -ne 0 ]]; then
    echo "Must run as root to modify $real_target" >&2
    exit 2
fi

if [[ ! -d "$backup_root" ]]; then
    mkdir -p -- "$backup_root"
    chmod 0700 -- "$backup_root"
    [[ $EUID -eq 0 ]] && chown 0:0 -- "$backup_root"
fi

mkdir -p -- "$backup_dir"
chmod 0700 -- "$backup_dir"
[[ $EUID -eq 0 ]] && chown 0:0 -- "$backup_dir"

cp -a -- "$real_target" "$backup_path"

meta_file="${backup_dir}/metadata.log"
printf 'timestamp=%s rule=7.1.2 source=%s backup=%s mode=%s uid=%s gid=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$real_target" "$backup_path" \
    "$mode" "$uid" "$gid" >> "$meta_file"
chmod 0600 -- "$meta_file"
[[ $EUID -eq 0 ]] && chown 0:0 -- "$meta_file"

if (( bad_owner == 1 )); then
    chown "${expect_uid}:${expect_gid}" -- "$real_target"
fi
if (( bad_mode == 1 )); then
    chmod "$new_chmod" -- "$real_target"
fi

final_stat=$(stat -Lc '%a %u %g' -- "$real_target")
read -r final_mode final_uid final_gid <<< "$final_stat"

echo "Updated $target: Mode=${mode}->${final_mode}, UID=${uid}->${final_uid}, GID=${gid}->${final_gid} (backup: $backup_dir)"
exit 0
