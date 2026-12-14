#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 3.3.1.3 - Ensure net.ipv4.conf.default.forwarding is configured (= 0)
# Tat chuyen tiep goi IPv4: may Victim khong phai router.
# Kiem tra 2 noi: gia tri RUNTIME (sysctl -n) va gia tri PERSISTENT trong file
# cau hinh (ap dung lai khi reboot), theo dung thu tu nap cua systemd-sysctl.
# exit 0 = PASS, 1 = FAIL, 2 = ERROR (khong doc duoc)
# =============================================================================

# -u: dung bien chua khai bao la loi; pipefail: loi trong pipe cung tinh.
# Khong dung -e vi script tu kiem soat ma thoat (0/1/2)
set -u
set -o pipefail

export LC_ALL=C

# Tham so sysctl can kiem tra va gia tri CIS yeu cau (0 = tat forwarding)
l_parameter_name="net.ipv4.conf.default.forwarding"
l_expected="0"
l_root="${CIS_TEST_ROOT:-}"

# CIS_TEST_ROOT: chi dung khi chay test (tests/network_member2_test.sh) de
# tro toi cay thu muc gia lap; chay that tren Victim thi rong
if [[ -n "$l_root" ]]; then
    l_root="${l_root%/}"
    if [[ -z "$l_root" || ! -d "$l_root" ]]; then
        echo "ERROR: Invalid CIS_TEST_ROOT" >&2
        exit 2
    fi
fi

# CIS_SYSCTL_BIN cho phep test thay sysctl bang ban gia lap
# Locate sysctl binary
l_sysctl_bin="${CIS_SYSCTL_BIN:-}"
if [[ -z "$l_sysctl_bin" ]]; then
    l_sysctl_bin="$(command -v sysctl 2>/dev/null || true)"
    [[ -z "$l_sysctl_bin" && -x /usr/sbin/sysctl ]] && l_sysctl_bin="/usr/sbin/sysctl"
    [[ -z "$l_sysctl_bin" && -x /sbin/sysctl ]] && l_sysctl_bin="/sbin/sysctl"
fi
if [[ -z "$l_sysctl_bin" || ! -x "$l_sysctl_bin" ]]; then
    echo "ERROR: sysctl command not found" >&2
    exit 2
fi

# Locate systemd-sysctl binary
l_systemdsysctl="${CIS_SYSTEMD_SYSCTL_BIN:-}"
if [[ -z "$l_systemdsysctl" ]]; then
    l_systemdsysctl="$(
        readlink -e /lib/systemd/systemd-sysctl 2>/dev/null \
        || readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null \
        || command -v systemd-sysctl 2>/dev/null \
        || true
    )"
fi
if [[ -z "$l_systemdsysctl" || ! -x "$l_systemdsysctl" ]]; then
    echo "ERROR: systemd-sysctl not found" >&2
    exit 2
fi

# BUOC 1: gia tri RUNTIME (kernel dang dung) - phai la so
# Read runtime parameter value
if ! l_runtime_raw="$("$l_sysctl_bin" -n "$l_parameter_name" 2>/dev/null)"; then
    echo "ERROR: Cannot read runtime sysctl $l_parameter_name" >&2
    exit 2
fi
l_runtime_value="$(awk '{$1=$1; print}' <<< "$l_runtime_raw")"
if [[ ! "$l_runtime_value" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Unexpected runtime value for $l_parameter_name: $l_runtime_value" >&2
    exit 2
fi

# BUOC 2: liet ke file cau hinh PERSISTENT theo DUNG thu tu nap.
# File nap sau ghi de file nap truoc -> gia tri cuoi cung moi la gia tri hieu luc
# Collect persistent sysctl files in effective load order (lowest -> highest priority)
a_files=()
a_resolved=()

# Doi duong dan tuyet doi sang cay test (neu co CIS_TEST_ROOT)
resolve_in_root() {
    local path="$1"
    if [[ -n "$l_root" && "$path" != "$l_root/"* && "$path" != "$l_root" ]]; then
        printf '%s%s\n' "$l_root" "$path"
    else
        printf '%s\n' "$path"
    fi
}

# Them file vao danh sach, bo qua neu trung (so sanh theo duong dan that
# sau readlink -e, vi /etc/sysctl.d/99-sysctl.conf la symlink toi /etc/sysctl.conf)
add_file() {
    local file="$1" resolved existing
    [[ -f "$file" ]] || return 0
    resolved="$(readlink -e "$file" 2>/dev/null)" || return 2
    for existing in "${a_resolved[@]}"; do
        [[ "$existing" == "$resolved" ]] && return 0
    done
    a_files+=("$file")
    a_resolved+=("$resolved")
}

# Chuyen 1 file xuong cuoi danh sach (= uu tien cao nhat)
move_file_to_end() {
    local file="$1" resolved i
    local -a new_files=() new_resolved=()
    [[ -f "$file" ]] || return 0
    resolved="$(readlink -e "$file" 2>/dev/null)" || return 2
    for i in "${!a_resolved[@]}"; do
        if [[ "${a_resolved[$i]}" != "$resolved" ]]; then
            new_files+=("${a_files[$i]}")
            new_resolved+=("${a_resolved[$i]}")
        fi
    done
    a_files=("${new_files[@]}" "$file")
    a_resolved=("${new_resolved[@]}" "$resolved")
}

# systemd-sysctl --cat-config in noi dung moi file theo thu tu nap, moi file
# mo dau bang dong '# /duong/dan.conf' -> awk ben duoi chi lay cac dong do
# (dong dau hoac ngay sau dong trong, tranh nham voi comment trong file)
if ! l_config="$("$l_systemdsysctl" --cat-config 2>/dev/null)"; then
    echo "ERROR: Cannot read sysctl configuration via systemd-sysctl" >&2
    exit 2
fi

while IFS= read -r l_fname; do
    [[ -n "$l_fname" ]] || continue
    l_fname="$(resolve_in_root "$l_fname")"
    add_file "$l_fname" || {
        echo "ERROR: Cannot resolve sysctl file $l_fname" >&2
        exit 2
    }
done < <(
    awk '
        NR == 1 || prev_blank == 1 {
            if ($0 ~ /^#[[:space:]]+(\/.*\.conf)[[:space:]]*$/) {
                line = $0
                sub(/^#[[:space:]]+/, "", line)
                sub(/[[:space:]]+$/, "", line)
                print line
            }
        }
        { prev_blank = ($0 ~ /^[[:space:]]*$/ ? 1 : 0) }
    ' <<< "$l_config"
)

# sysctl --system loads /etc/sysctl.conf after sysctl.d if not already linked via 99-sysctl.conf
add_file "${l_root}/etc/sysctl.conf" || {
    echo "ERROR: Cannot resolve ${l_root}/etc/sysctl.conf" >&2
    exit 2
}

# UFW khi bat se nap file IPT_SYSCTL (mac dinh /etc/ufw/sysctl.conf) -> file
# nay co the ghi de cuoi cung, nen dua xuong cuoi danh sach
# UFW applies IPT_SYSCTL during ufw startup/reload (highest effective override if active)
if [[ -f "${l_root}/etc/default/ufw" ]]; then
    if [[ ! -r "${l_root}/etc/default/ufw" ]]; then
        echo "ERROR: Cannot read ${l_root}/etc/default/ufw" >&2
        exit 2
    fi
    l_ufw_file="$(
        awk '
            /^[[:space:]]*IPT_SYSCTL=/ {
                val = $0
                sub(/^[[:space:]]*IPT_SYSCTL=[[:space:]]*/, "", val)
                sub(/[[:space:]]*#.*$/, "", val)
                gsub(/^["'\'']|["'\'']$/, "", val)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                if (val != "") last = val
            }
            END { if (last != "") print last }
        ' "${l_root}/etc/default/ufw"
    )"
    if [[ -n "$l_ufw_file" ]]; then
        l_ufw_file="$(resolve_in_root "$l_ufw_file")"
        move_file_to_end "$l_ufw_file" || {
            echo "ERROR: Cannot resolve UFW sysctl file $l_ufw_file" >&2
            exit 2
        }
    fi
fi

a_output=()
a_conflicts=()
l_effective_value=""
l_effective_file=""

# BUOC 3: doc tung file, awk tim dong '<tham so> = <gia tri>':
# - bo dong trong / comment (# ;)
# - chuan hoa key: bo dau '-' o dau, doi '/' thanh '.'
# - in 'so_dong<TAB>gia_tri'
# Gia tri cuoi cung gap duoc = gia tri hieu luc; gia tri khac 0 = CONFLICT
for l_file in "${a_files[@]}"; do
    if [[ ! -r "$l_file" ]]; then
        echo "ERROR: Cannot read $l_file" >&2
        exit 2
    fi

    if ! l_matches="$(
        awk -v target="$l_parameter_name" '
            {
                line = $0
                sub(/\r$/, "", line)
                if (line ~ /^[[:space:]]*([#;].*)?$/) next
                eq = index(line, "=")
                if (eq == 0) next
                key = substr(line, 1, eq - 1)
                val = substr(line, eq + 1)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
                sub(/^-/, "", key)
                gsub(/\//, ".", key)
                if (key != target) next
                sub(/[[:space:]]*[#;].*$/, "", val)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                printf "%d\t%s\n", NR, val
            }
        ' "$l_file"
    )"; then
        echo "ERROR: Cannot inspect $l_file" >&2
        exit 2
    fi

    [[ -n "$l_matches" ]] || continue

    while IFS=$'\t' read -r l_lineno l_val; do
        [[ -n "$l_lineno" ]] || continue
        l_display_val="${l_val:-<empty>}"
        l_effective_value="$l_display_val"
        l_effective_file="${l_file}:${l_lineno}"
        a_output+=(
            " - \"$l_parameter_name = $l_display_val\" is set in: \"$l_file\" (line $l_lineno)"
        )
        if [[ "$l_val" != "$l_expected" ]]; then
            a_conflicts+=("${l_file}:${l_lineno}=${l_display_val}")
            a_output+=(
                " - CONFLICT: \"$l_parameter_name = $l_display_val\" in \"$l_file\" (line $l_lineno)"
            )
        fi
    done <<< "$l_matches"
done

# Ghep danh sach xung dot thanh chuoi de in
l_conflicts_str="none"
if [[ "${#a_conflicts[@]}" -gt 0 ]]; then
    l_conflicts_str="$(printf '%s, ' "${a_conflicts[@]}")"
    l_conflicts_str="${l_conflicts_str%, }"
fi

# In KEY=VALUE cho _check.yml parse, kem danh sach chi tiet tung dong cau hinh
printf 'KEY=%s\n' "$l_parameter_name"
printf 'RUNTIME=%s\n' "$l_runtime_value"
printf 'EFFECTIVE_PERSISTENT=%s\n' "${l_effective_value:-N/A}"
printf 'EFFECTIVE_FILE=%s\n' "${l_effective_file:-N/A}"
printf 'CONFLICTS=%s\n' "$l_conflicts_str"

if [[ "${#a_output[@]}" -gt 0 ]]; then
    printf '%s\n' "${a_output[@]}"
fi

# BUOC 4: KET LUAN - runtime = 0 VA persistent hieu luc = 0 VA khong xung dot
# -> exit 0 (PASS); nguoc lai exit 1 (FAIL). Loi doc du lieu da exit 2 o tren
if [[ "$l_runtime_value" == "$l_expected" &&
      "$l_effective_value" == "$l_expected" &&
      "${#a_conflicts[@]}" -eq 0 ]]; then
    exit 0
fi

exit 1
