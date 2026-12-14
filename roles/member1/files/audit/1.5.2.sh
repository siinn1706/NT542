#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 1.5.2 - Ensure fs.protected_symlinks is configured (= 1)
# Kiem tra 2 noi:
#   - RUNTIME   : gia tri kernel dang dung (sysctl -n)
#   - PERSISTENT: gia tri trong file cau hinh -> se ap dung lai sau reboot
# Thu tu doc file theo dung cach systemd-sysctl ap dung; file doc SAU ghi de
# file doc TRUOC -> gia tri cuoi cung la gia tri hieu luc (effective).
# DAT khi: runtime = 1, persistent = 1, va khong co file /etc/* nao dat khac 1.
# =============================================================================

# Che do an toan cua bash
set -euo pipefail
export LC_ALL=C

# Tham so kernel can kiem tra va gia tri mong doi
l_rule_id="1.5.2"
l_param="fs.protected_symlinks"
l_expected="1"

# CIS_TEST_ROOT chi dung cho unit test
l_root="${CIS_TEST_ROOT:-}"
if [[ -n "$l_root" ]]; then
    l_root="$(readlink -e "$l_root" 2>/dev/null || printf '%s' "$l_root")"
    l_root="${l_root%/}"
fi

# BUOC 1: doc gia tri runtime; phai la so, neu khong -> ERROR
if ! l_runtime="$(sysctl -n "$l_param" 2>/dev/null | tr -d '[:space:]')" || [[ ! "$l_runtime" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Cannot read runtime sysctl parameter ${l_param}" >&2
    echo "PARAMETER=${l_param}"
    echo "STATE=error"
    exit 2
fi

if [[ -n "$l_root" ]]; then
    l_systemdsysctl="$(command -v systemd-sysctl 2>/dev/null || readlink -e "${l_root}/lib/systemd/systemd-sysctl" 2>/dev/null || readlink -e "${l_root}/usr/lib/systemd/systemd-sysctl" 2>/dev/null || true)"
else
    l_systemdsysctl="$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null || readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)"
fi

# BUOC 2: tim chuong trinh systemd-sysctl (dich vu nap sysctl khi boot)
if [[ -z "$l_systemdsysctl" || ! -x "$l_systemdsysctl" ]]; then
    echo "ERROR: systemd-sysctl not found" >&2
    echo "PARAMETER=${l_param}"
    echo "STATE=error"
    exit 2
fi

# --cat-config in noi dung cac file cau hinh theo dung thu tu ap dung,
# moi file bat dau bang dong '# /duong/dan/file.conf'
if ! l_cat_config="$("$l_systemdsysctl" --cat-config 2>&1)"; then
    echo "ERROR: Cannot read sysctl configuration via systemd-sysctl: ${l_cat_config}" >&2
    echo "PARAMETER=${l_param}"
    echo "STATE=error"
    exit 2
fi

a_files=()

# Ham doi duong dan sang cay test (khi chay unit test)
map_cfg_path() {
    local l_in="$1"
    if [[ -n "$l_root" && "$l_in" != "${l_root}"* ]]; then
        printf '%s\n' "${l_root}${l_in}"
    else
        printf '%s\n' "$l_in"
    fi
}

# Ham them file vao danh sach (bo qua trung lap / file khong ton tai)
add_file() {
    local l_candidate="$1" l_resolved="" l_existing=""
    [[ -f "$l_candidate" ]] || return 0
    l_resolved="$(readlink -e "$l_candidate" 2>/dev/null || true)"
    [[ -n "$l_resolved" && -f "$l_resolved" ]] || return 0
    for l_existing in "${a_files[@]+"${a_files[@]}"}"; do
        [[ "$l_existing" == "$l_resolved" ]] && return 0
    done
    a_files+=("$l_resolved")
}

# BUOC 3: lay danh sach file tu cac dong '# /...conf' cua --cat-config
while IFS= read -r l_fname; do
    [[ -n "$l_fname" ]] || continue
    add_file "$(map_cfg_path "$l_fname")"
done < <(printf '%s\n' "$l_cat_config" | sed -nE 's/^#[[:space:]]+(\/.*\.conf)$/\1/p')

# Them /etc/sysctl.conf va file sysctl rieng cua UFW (IPT_SYSCTL trong
# /etc/default/ufw, UFW nap file nay khi bat) vi chung cung co the ghi de
add_file "${l_root}/etc/sysctl.conf"

if [[ -r "${l_root}/etc/default/ufw" ]]; then
    l_ufw_sysctl="$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ { gsub(/["'\''[:space:]]/, "", $2); print $2 }' "${l_root}/etc/default/ufw" | tail -n 1 || true)"
    if [[ -n "$l_ufw_sysctl" ]]; then
        add_file "$(map_cfg_path "$l_ufw_sysctl")"
    fi
fi

l_effective_persistent="N/A"
l_effective_file="none"
a_etc_conflicts=()
a_all_conflicts=()
a_entries=()

# BUOC 4: doc tung file theo thu tu; awk lay gia tri CUOI cung cua
# fs.protected_symlinks trong file (bo comment # ; va khoang trang).
# File sau ghi de file truoc -> l_effective_persistent la gia tri hieu luc.
# Gia tri khac 1 o file /etc/* duoc ghi la xung dot (conflict)
for l_file in "${a_files[@]+"${a_files[@]}"}"; do
    if [[ ! -r "$l_file" ]]; then
        echo "ERROR: Cannot read sysctl configuration file $l_file" >&2
        echo "PARAMETER=${l_param}"
        echo "STATE=error"
        exit 2
    fi

    l_file_val="$(awk '
        /^[[:space:]]*-?fs[./]protected_symlinks[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=/, "", line)
            sub(/[#;].*$/, "", line)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
            val = line
            found = 1
        }
        END {
            if (found) print val
        }
    ' "$l_file")"

    [[ -n "$l_file_val" ]] || continue

    l_rel_file="${l_file#"${l_root}"}"
    l_effective_persistent="$l_file_val"
    l_effective_file="$l_rel_file"
    a_entries+=("${l_rel_file}=${l_file_val}")

    if [[ "$l_file_val" != "$l_expected" ]]; then
        a_all_conflicts+=("${l_rel_file}=${l_file_val}")
        if [[ "$l_rel_file" == /etc/* ]]; then
            a_etc_conflicts+=("${l_rel_file}=${l_file_val}")
        fi
    fi
done

# Ghep cac mang thanh chuoi phan cach dau phay de in ra
l_etc_conflicts_str="none"
if (( ${#a_etc_conflicts[@]} > 0 )); then
    l_etc_conflicts_str="$(IFS=','; echo "${a_etc_conflicts[*]}")"
fi

l_all_conflicts_str="none"
if (( ${#a_all_conflicts[@]} > 0 )); then
    l_all_conflicts_str="$(IFS=','; echo "${a_all_conflicts[*]}")"
fi

l_entries_str="none"
if (( ${#a_entries[@]} > 0 )); then
    l_entries_str="$(IFS=','; echo "${a_entries[*]}")"
fi

# BUOC 5: KET LUAN - runtime dung + persistent dung + khong xung dot -> PASS
if [[ "$l_runtime" == "$l_expected" && "$l_effective_persistent" == "$l_expected" && "$l_etc_conflicts_str" == "none" ]]; then
    l_state="compliant"
    l_details="${l_param} runtime=${l_runtime}, effective_persistent=${l_effective_persistent} (${l_effective_file})"
    l_rc=0
else
    l_state="non_compliant"
    l_details="${l_param} runtime=${l_runtime}, effective_persistent=${l_effective_persistent} (${l_effective_file}), etc_conflicts=${l_etc_conflicts_str}"
    l_rc=1
fi

# In KEY=VALUE cho 1.5.2_check.yml parse
printf 'PARAMETER=%s\n' "$l_param"
printf 'RUNTIME=%s\n' "$l_runtime"
printf 'EFFECTIVE_PERSISTENT=%s\n' "$l_effective_persistent"
printf 'EFFECTIVE_FILE=%s\n' "$l_effective_file"
printf 'ETC_CONFLICTS=%s\n' "$l_etc_conflicts_str"
printf 'ALL_CONFLICTS=%s\n' "$l_all_conflicts_str"
printf 'PERSISTENT_ENTRIES=%s\n' "$l_entries_str"
printf 'STATE=%s\n' "$l_state"
printf 'DETAILS=%s\n' "$l_details"

# 0 = PASS, 1 = FAIL, 2 = ERROR
exit "$l_rc"
