#!/usr/bin/env bash
# CIS 7.1.13 - Ensure SUID and SGID files are reviewed (Manual, read-only collector)

set -euo pipefail
export LC_ALL=C

DPKG_CMD="${CIS_DPKG_CMD:-dpkg}"
SCAN_PATHS="${CIS_SCAN_PATHS:-}"
SKIP_FSTYPES='^(proc|sysfs|devtmpfs|devpts|cgroup2?|securityfs|pstore|bpf|debugfs|tracefs|mqueue|hugetlbfs|fusectl|configfs|efivarfs|autofs|binfmt_misc|nsfs|rpc_pipefs|squashfs|iso9660|nfs4?|cifs|smb3|fuse\..*)$'

if [[ -z "$SCAN_PATHS" ]] && ! command -v findmnt >/dev/null 2>&1; then
    echo "findmnt command not found" >&2
    exit 2
fi

scan_targets() {
    local fstype target opts p
    if [[ -n "$SCAN_PATHS" ]]; then
        local IFS=':'
        for p in $SCAN_PATHS; do
            [[ -d "$p" ]] && printf '%s\n' "$p"
        done | LC_ALL=C sort -u
        return 0
    fi

    findmnt -rn -o FSTYPE,TARGET,OPTIONS 2>/dev/null | while IFS=' ' read -r fstype target opts; do
        [[ "$fstype" =~ $SKIP_FSTYPES ]] && continue
        [[ ",${opts}," == *,nosuid,* || ",${opts}," == *,noexec,* ]] && continue
        printf '%b\n' "$target"
    done | LC_ALL=C sort -u
}

owner_pkg() {
    local f="$1" alt out
    if [[ "$f" == /usr/* ]]; then
        alt="${f#/usr}"
    else
        alt="/usr${f}"
    fi
    out=$("$DPKG_CMD" -S "$f" 2>/dev/null || "$DPKG_CMD" -S "$alt" 2>/dev/null || true)
    out=$(awk '!/^(local )?diversion / && NF > 0 {print; exit}' <<< "$out")
    if [[ -n "$out" && "$out" == *": "* ]]; then
        printf '%s\n' "${out%%: *}"
    fi
}

declare -A verify_cache=()
pkg_modified() {
    local pkg_list="$1" f="$2" alt pkg trimmed
    if [[ "$f" == /usr/* ]]; then
        alt="${f#/usr}"
    else
        alt="/usr${f}"
    fi

    local IFS=','
    for pkg in $pkg_list; do
        trimmed="${pkg#"${pkg%%[![:space:]]*}"}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
        [[ -z "$trimmed" ]] && continue
        if [[ -z "${verify_cache[$trimmed]+x}" ]]; then
            verify_cache["$trimmed"]=$("$DPKG_CMD" --verify "$trimmed" 2>/dev/null || true)
        fi
        if awk -v a="$f" -v b="$alt" '
            substr($1, 3, 1) == "5" {
                idx = index($0, "/")
                if (idx > 0) {
                    p = substr($0, idx)
                    if (p == a || p == b) {
                        found = 1
                        exit
                    }
                }
            }
            END { exit !found }
        ' <<< "${verify_cache[$trimmed]}"; then
            return 0
        fi
    done
    return 1
}

csv_escape() {
    local s="$1"
    printf '%s' "${s//\"/\"\"}"
}

echo "Rule: 7.1.13 - Ensure SUID and SGID files are reviewed"
echo "Host: $(hostname 2>/dev/null || uname -n)"
echo "TimestampUTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Mode: read-only"
if [[ $EUID -ne 0 ]]; then
    echo "Warning: running as non-root (uid=$EUID); files in unreadable directories may be missed"
fi

mapfile -t targets < <(scan_targets)
echo "ScannedMounts: ${targets[*]:-none}"

total=0
pkg_count=0
unowned=0
modified=0
csv_rows=()
flagged_rows=()

if (( ${#targets[@]} > 0 )); then
    while IFS= read -r -d '' f; do
        stat_out=$(stat -c '%a %U %G' -- "$f" 2>/dev/null) || {
            echo "Warning: unable to stat $f" >&2
            continue
        }
        read -r mode owner group <<< "$stat_out"
        ftype=""
        (( (8#$mode & 8#4000) != 0 )) && ftype+="SUID"
        (( (8#$mode & 8#2000) != 0 )) && ftype+="${ftype:+/}SGID"

        pkg=$(owner_pkg "$f")
        if [[ -z "$pkg" ]]; then
            status="UNOWNED"
            unowned=$((unowned + 1))
            flagged_rows+=("${status}: ${f} (${ftype}, ${mode}, ${owner}:${group})")
        elif pkg_modified "$pkg" "$f"; then
            status="MODIFIED"
            modified=$((modified + 1))
            flagged_rows+=("${status}: ${f} (${ftype}, ${mode}, ${owner}:${group}, pkg=${pkg})")
        else
            status="PKG"
            pkg_count=$((pkg_count + 1))
        fi
        total=$((total + 1))

        csv_rows+=("\"$(csv_escape "$f")\",${mode},\"$(csv_escape "$owner")\",\"$(csv_escape "$group")\",${ftype},\"$(csv_escape "${pkg:--}")\",${status}")
    done < <(
        for m in "${targets[@]}"; do
            find "$m" -xdev -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null || true
        done | LC_ALL=C sort -z -u
    )
fi

echo "Summary: Total=${total}, PKG=${pkg_count}, MODIFIED=${modified}, UNOWNED=${unowned}"
echo "--- FLAGGED (UNOWNED / MODIFIED) ---"
if (( ${#flagged_rows[@]} == 0 )); then
    echo "none"
else
    printf '%s\n' "${flagged_rows[@]}"
fi

echo "--- CSV BEGIN ---"
echo "path,mode,owner,group,type,package,status"
if (( ${#csv_rows[@]} > 0 )); then
    printf '%s\n' "${csv_rows[@]}"
fi
echo "--- CSV END ---"
echo "[MANUAL] Review CSV above; UNOWNED/MODIFIED entries require human justification or manual bit removal (read-only collector; no files modified)"

exit 0
