#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 6.1.2.8 - Cai dat goi rsyslog-gnutls
# Cac buoc: kiem tra apt cache con moi khong -> (neu cu) apt-get update ->
# apt-get install -> neu loi ma chua update thi update roi thu lai -> verify bang dpkg-query.
# exit 0 = thanh cong, 1 = cai that bai, 2 = loi moi truong/tham so
# =============================================================================

set -euo pipefail
export LC_ALL=C
# noninteractive: apt khong hien hop thoai hoi nguoi dung (chay tu dong qua Ansible)
export DEBIAN_FRONTEND=noninteractive

package="rsyslog-gnutls"

# Can apt-get va dpkg-query
if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg-query >/dev/null 2>&1; then
    echo "ERROR: apt-get or dpkg-query unavailable" >&2
    exit 2
fi

# apt_cache_needs_update: quyet dinh co can 'apt-get update' khong (tranh update thua,
# giup chay nhanh va it phu thuoc mang). Tra ve:
#   0 = can update (chua co danh sach goi, qua cu > max_age giay, hoac goi khong co ban cai)
#   1 = khong can update
#   2 = tham so CIS_APT_CACHE_MAX_AGE sai
# Thoi diem moi nhat lay tu mtime cac file index trong /var/lib/apt/lists va file stamp.
apt_cache_needs_update() {
    local lists_dir="${CIS_APT_LISTS_DIR:-/var/lib/apt/lists}"
    local stamp_file="${CIS_APT_STAMP_FILE:-/var/lib/apt/periodic/update-success-stamp}"
    local max_age="${CIS_APT_CACHE_MAX_AGE:-3600}"
    local -a index_files=()
    local f mtime newest=0 now candidate

    if [[ ! "$max_age" =~ ^[0-9]+$ ]]; then
        echo "ERROR: Invalid CIS_APT_CACHE_MAX_AGE=$max_age" >&2
        return 2
    fi

    if [[ ! -d "$lists_dir" ]]; then
        return 0
    fi

    shopt -s nullglob
    for f in "$lists_dir"/*Packages* "$lists_dir"/*InRelease "$lists_dir"/*Release; do
        if [[ -f "$f" && -s "$f" ]]; then
            index_files+=("$f")
        fi
    done
    shopt -u nullglob

    if (( ${#index_files[@]} == 0 )); then
        return 0
    fi

    for f in "${index_files[@]}"; do
        mtime="$(stat -c %Y "$f" 2>/dev/null || echo 0)"
        if [[ "$mtime" =~ ^[0-9]+$ ]] && (( mtime > newest )); then
            newest="$mtime"
        fi
    done

    if [[ -f "$stamp_file" ]]; then
        mtime="$(stat -c %Y "$stamp_file" 2>/dev/null || echo 0)"
        if [[ "$mtime" =~ ^[0-9]+$ ]] && (( mtime > newest )); then
            newest="$mtime"
        fi
    fi

    now="$(date +%s)"
    if (( newest == 0 || now - newest > max_age )); then
        return 0
    fi

    if command -v apt-cache >/dev/null 2>&1; then
        candidate="$(apt-cache policy "$package" 2>/dev/null \
            | awk '/^[[:space:]]*Candidate:/ {print $2; exit}' || true)"
        if [[ -z "$candidate" || "$candidate" == "(none)" ]]; then
            return 0
        fi
    fi

    return 1
}

# Goi ham kiem tra cache ('|| cache_rc=$?' de khong bi set -e dung script)
cache_rc=0
apt_cache_needs_update || cache_rc=$?
if (( cache_rc == 2 )); then
    exit 2
fi

# Can thi update truoc khi cai
updated=0
if (( cache_rc == 0 )); then
    apt-get update
    updated=1
fi

# Cai goi. --force-confdef/--force-confold: neu co xung dot file cau hinh thi GIU
# ban cu cua admin (khong ghi de cau hinh dang dung). Cai loi ma chua update -> update roi thu lai.
if ! apt-get install -y \
    -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold \
    "$package"; then
    if (( updated == 0 )); then
        apt-get update
        apt-get install -y \
            -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold \
            "$package"
    else
        echo "ERROR: Failed to install package $package" >&2
        exit 1
    fi
fi

# Verify: goi phai o trang thai 'install ok installed'
status="$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null || true)"
if [[ "$status" != "install ok installed" ]]; then
    echo "ERROR: Package $package installation incomplete (Status=${status:-unknown})" >&2
    exit 1
fi

echo "Package=$package, Status=$status"
