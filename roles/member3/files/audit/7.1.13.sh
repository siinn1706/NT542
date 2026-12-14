#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 7.1.13 - Ra soat cac file SUID/SGID (Manual, collector chi doc)
# File co bit SUID/SGID chay voi quyen cua chu file (thuong la root) -> neu bi
# thay the hoac la file la thi co the dung de leo thang dac quyen.
# Script tim moi file SUID/SGID tren cac phan vung that, roi phan loai:
#   PKG      : thuoc mot goi dpkg va noi dung khong bi sua -> binh thuong
#   MODIFIED : thuoc goi nhung checksum khac (dpkg --verify) -> dang ngo
#   UNOWNED  : khong thuoc goi nao -> can giai trinh
# In tong ket + danh sach dang ngo + bang CSV day du. Khong sua file nao, exit 0.
# =============================================================================
# CIS 7.1.13 - Ensure SUID and SGID files are reviewed (Manual, read-only collector)

set -euo pipefail
export LC_ALL=C

# DPKG_CMD / CIS_SCAN_PATHS: cho phep test thay dpkg gia va thu muc quet.
# SKIP_FSTYPES: bo qua filesystem ao/mang/chi doc (proc, sysfs, nfs, squashfs...)
# vi khong chua file SUID that cua he thong hoac quet rat cham.
DPKG_CMD="${CIS_DPKG_CMD:-dpkg}"
SCAN_PATHS="${CIS_SCAN_PATHS:-}"
SKIP_FSTYPES='^(proc|sysfs|devtmpfs|devpts|cgroup2?|securityfs|pstore|bpf|debugfs|tracefs|mqueue|hugetlbfs|fusectl|configfs|efivarfs|autofs|binfmt_misc|nsfs|rpc_pipefs|squashfs|iso9660|nfs4?|cifs|smb3|fuse\..*)$'

# Can findmnt de liet ke diem mount (tru khi test da chi dinh thu muc)
if [[ -z "$SCAN_PATHS" ]] && ! command -v findmnt >/dev/null 2>&1; then
    echo "findmnt command not found" >&2
    exit 2
fi

# scan_targets: danh sach diem mount can quet.
# Bo qua mount co tuy chon nosuid/noexec vi tren do bit SUID khong co tac dung.
# printf %b: giai ma ky tu dac biet trong ten (vd \040 = dau cach).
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

# owner_pkg: tim goi dpkg so huu file (dpkg -S). Ubuntu da gop /bin vao /usr/bin
# (usrmerge) nen thu ca duong dan co va khong co tien to /usr. Bo dong 'diversion'.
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

# pkg_modified: kiem tra file co bi sua so voi goi goc khong.
# dpkg --verify in dong dang '??5??????  /duong/dan' khi checksum MD5 khac
# -> ky tu thu 3 la '5' nghia la noi dung bi thay doi.
# verify_cache: moi goi chi chay dpkg --verify 1 lan (tang toc).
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

# csv_escape: nhan doi dau " de ghi an toan vao CSV
csv_escape() {
    local s="$1"
    printf '%s' "${s//\"/\"\"}"
}

# Tieu de bao cao; canh bao neu khong chay bang root (co the bo sot file)
echo "Rule: 7.1.13 - Ensure SUID and SGID files are reviewed"
echo "Host: $(hostname 2>/dev/null || uname -n)"
echo "TimestampUTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Mode: read-only"
if [[ $EUID -ne 0 ]]; then
    echo "Warning: running as non-root (uid=$EUID); files in unreadable directories may be missed"
fi

# Lay danh sach mount can quet
mapfile -t targets < <(scan_targets)
echo "ScannedMounts: ${targets[*]:-none}"

# Bo dem tong / PKG / MODIFIED / UNOWNED va mang dong CSV, dong dang ngo
total=0
pkg_count=0
unowned=0
modified=0
csv_rows=()
flagged_rows=()

# Vong lap chinh: voi moi file SUID/SGID tim duoc
#   - doc quyen, owner, group; xac dinh la SUID (4000) va/hoac SGID (2000)
#   - phan loai UNOWNED / MODIFIED / PKG
#   - them 1 dong CSV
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
        # find -xdev: khong di sang phan vung khac; -perm -4000/-2000: co bit SUID/SGID;
        # -print0 + sort -z -u: an toan voi ten file co dau cach, loai trung
        for m in "${targets[@]}"; do
            find "$m" -xdev -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null || true
        done | LC_ALL=C sort -z -u
    )
fi

# Xuat ket qua: tong ket, danh sach dang ngo, bang CSV de nguoi danh gia ra soat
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
