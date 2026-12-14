#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 1.1.1.11 - Vo hieu hoa module filesystem khong dung
# Cach lam: goi lai script audit (collector) lay danh sach 'LoadableUnused', roi ghi
# file /etc/modprobe.d/60-cis-unused-fs.conf voi moi module 2 dong:
#   install <mod> /bin/false   -> moi lan nap module se chay /bin/false (that bai)
#   blacklist <mod>            -> khong tu dong nap theo alias
# Nguyen tac an toan:
#   - KHONG dung den module dang load/dang dung (chi bao can xu ly bang tay)
#   - backup file cau hinh cu truoc khi ghi, verify lai bang collector,
#     verify that bai -> tu dong khoi phuc backup
#   - DRY_RUN=1: chi in ke hoach, khong ghi gi
# exit 0 = xong/da dat, 1 = con module dang load can go thu cong, 2 = loi
# =============================================================================
# CIS 1.1.1.11 - Disable filesystem kernel modules that the read-only collector
# reports as unused and not loaded. Loaded or in-use modules are never touched.

set -euo pipefail
export LC_ALL=C

# CIS_TEST_ROOT: thu muc goc gia lap khi test (rong = he thong that).
# COLLECTOR: duong dan script audit 1.1.1.11 (mac dinh ../audit/1.1.1.11.sh).
# CONFIG_FILE: file cau hinh modprobe ma rule nay quan ly.
l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"
DRY_RUN="${DRY_RUN:-0}"
COLLECTOR="${CIS_1_1_1_11_COLLECTOR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../audit/1.1.1.11.sh}"
CONFIG_FILE="${l_root}/etc/modprobe.d/60-cis-unused-fs.conf"
BACKUP_BASE="${l_root}/var/backups"

# die: in loi ra stderr va thoat ma 2 (ERROR)
die() {
    echo "ERROR: $*" >&2
    exit 2
}

# Chay that (khong test) thi bat buoc quyen root; collector phai ton tai
if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    die "Root privileges required"
fi
[[ -r "$COLLECTOR" ]] || die "Collector not found: $COLLECTOR"

# collect: chay collector, tra ve 'N/A' neu khong co thu muc module,
# nguoc lai tra ve noi dung dong LoadableUnused (bo phan tieu de)
collect() {
    local out
    out="$(bash "$COLLECTOR")" || die "Collector failed"
    if grep -q '^\[MANUAL/N/A\]' <<< "$out"; then
        echo "N/A"
        return 0
    fi
    grep -m1 '^LoadableUnused (' <<< "$out" | sed 's/^LoadableUnused ([0-9]*): //' || die "Collector output has no LoadableUnused line"
}

# Lan thu thap thu nhat (truoc khi sua)
l_unused="$(collect)"
if [[ "$l_unused" == "N/A" ]]; then
    echo "1.1.1.11: no filesystem module directory; nothing to disable"
    exit 0
fi

# Tach danh sach: module dang load -> a_loaded (khong tu dong xu ly);
# module chua load -> a_disable (se tat). Kiem tra ten hop le [a-z0-9_] de tranh
# chen noi dung la vao file cau hinh.
a_disable=()
a_loaded=()
for l_entry in $l_unused; do
    [[ "$l_entry" == "none" ]] && continue
    if [[ "$l_entry" == *"(loaded)" ]]; then
        a_loaded+=("${l_entry%(loaded)}")
        continue
    fi
    [[ "$l_entry" =~ ^[a-z0-9_]+$ ]] || die "Unexpected module name: $l_entry"
    a_disable+=("$l_entry")
done

# Khong con module nao -> da dat, khong ghi gi (idempotent)
if (( ${#a_disable[@]} == 0 && ${#a_loaded[@]} == 0 )); then
    echo "1.1.1.11: already compliant (0 unused filesystem modules loadable)"
    exit 0
fi

# Tao noi dung file cau hinh moi trong file tam:
#   gop cac module da tat tu lan truoc (doc lai file cu) + module moi can tat,
#   sap xep loai trung -> moi module sinh 2 dong install/blacklist.
# Nho vay chay nhieu lan khong bi mat cau hinh cu va khong trung lap.
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT
{
    echo "# CIS 1.1.1.11 - unused filesystem kernel modules (managed by NT542 CIS remediation)"
    {
        if [[ -f "$CONFIG_FILE" ]]; then
            awk '$1 == "install" && $3 ~ /^(\/usr)?\/bin\/false$/ {print $2}' "$CONFIG_FILE"
        fi
        printf '%s\n' "${a_disable[@]+"${a_disable[@]}"}"
    } | awk 'NF' | sort -u | while IFS= read -r l_mod; do
        printf 'install %s /bin/false\nblacklist %s\n' "$l_mod" "$l_mod"
    done
} > "$tmp_file"

# Che do chay thu: chi in ra se tat module nao, khong ghi file
if [[ "$DRY_RUN" == "1" ]]; then
    echo "DRY_RUN: would disable ${#a_disable[@]} module(s) in $CONFIG_FILE: ${a_disable[*]:-none}"
    if (( ${#a_loaded[@]} > 0 )); then
        echo "DRY_RUN: loaded module(s) need manual unload first: ${a_loaded[*]}"
    fi
    exit 0
fi

# Backup file cau hinh cu vao /var/backups/cis-1.1.1.11.XXXX (quyen 700).
# Neu truoc do chua co file thi tao danh dau .absent de khi khoi phuc se xoa file.
# Sau do cai file moi voi quyen 0644.
BACKUP_DIR=""
if (( ${#a_disable[@]} > 0 )); then
    mkdir -p "$BACKUP_BASE" "$(dirname "$CONFIG_FILE")"
    BACKUP_DIR="$(mktemp -d "${BACKUP_BASE}/cis-1.1.1.11.XXXXXXXX")"
    chmod 700 "$BACKUP_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -a "$CONFIG_FILE" "$BACKUP_DIR/"
    else
        : > "$BACKUP_DIR/.absent"
    fi
    install -m 0644 "$tmp_file" "$CONFIG_FILE"
    echo "Backup saved to $BACKUP_DIR"
    echo "Disabled ${#a_disable[@]} module(s) in $CONFIG_FILE: ${a_disable[*]}"
fi

# restore: khoi phuc trang thai cu tu backup (dung khi verify that bai)
restore() {
    [[ -n "$BACKUP_DIR" ]] || return 0
    if [[ -f "$BACKUP_DIR/.absent" ]]; then
        rm -f "$CONFIG_FILE"
    else
        cp -a "$BACKUP_DIR/$(basename "$CONFIG_FILE")" "$CONFIG_FILE"
    fi
    echo "Restored $CONFIG_FILE from $BACKUP_DIR" >&2
}

# VERIFY: chay lai collector sau khi sua
l_after="$(collect)"
a_left=()
for l_entry in $l_after; do
    [[ "$l_entry" == "none" ]] || a_left+=("$l_entry")
done

# Con module chua load ma van load duoc -> cau hinh khong co tac dung -> khoi phuc, exit 2.
# Chi con module dang load -> exit 1: can go module bang tay (khong tu go vi co the
# lam hong he thong dang chay).
if (( ${#a_left[@]} > 0 )); then
    for l_entry in "${a_left[@]}"; do
        if [[ "$l_entry" != *"(loaded)" ]]; then
            restore
            echo "ERROR: Verification failed; still loadable: ${a_left[*]}" >&2
            exit 2
        fi
    done
    echo "FAIL: loaded module(s) need manual unload before they can be disabled: ${a_left[*]}"
    exit 1
fi

echo "1.1.1.11: 0 unused filesystem modules remain loadable"
exit 0
