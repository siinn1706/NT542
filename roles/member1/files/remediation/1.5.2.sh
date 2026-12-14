#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 1.5.2 - Dat fs.protected_symlinks = 1
# Cac buoc:
#   1. Doc runtime va cau hinh hieu luc (giong audit). Da dat -> thoat.
#   2. Backup gia tri runtime cu.
#   3. Comment (khong xoa) cac dong dat gia tri sai trong file /etc/*
#   4. Ghi /etc/sysctl.d/60-fs_sysctl.conf: fs.protected_symlinks = 1
#   5. Ap dung ngay: sysctl -w fs.protected_symlinks=1
#   6. Kiem tra lai ca runtime va persistent
# =============================================================================

# Che do an toan cua bash
set -euo pipefail
export LC_ALL=C

l_rule_id="1.5.2"
l_param="fs.protected_symlinks"
l_expected="1"

l_root="${CIS_TEST_ROOT:-}"
if [[ -n "$l_root" ]]; then
    l_root="$(readlink -e "$l_root" 2>/dev/null || printf '%s' "$l_root")"
    l_root="${l_root%/}"
fi

# Can root de ghi /etc/sysctl.d va sysctl -w
if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

# File cau hinh rieng cua rule (60- de nap sau file mac dinh cua he thong)
SYSCTL_DIR="${l_root}/etc/sysctl.d"
CONFIG_FILE="${SYSCTL_DIR}/60-fs_sysctl.conf"
BACKUP_BASE="${l_root}/var/backups"

tmp_file=""
# Xoa file tam khi script ket thuc
trap 'rm -f "${tmp_file:-}"' EXIT

# Doc gia tri runtime ban dau
if ! l_initial_runtime="$(sysctl -n "$l_param" 2>/dev/null | tr -d '[:space:]')" || [[ ! "$l_initial_runtime" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Cannot read runtime sysctl parameter ${l_param}" >&2
    exit 2
fi

if [[ -n "$l_root" ]]; then
    l_systemdsysctl="$(command -v systemd-sysctl 2>/dev/null || readlink -e "${l_root}/lib/systemd/systemd-sysctl" 2>/dev/null || readlink -e "${l_root}/usr/lib/systemd/systemd-sysctl" 2>/dev/null || true)"
else
    l_systemdsysctl="$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null || readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)"
fi

# Can systemd-sysctl de biet thu tu file cau hinh
if [[ -z "$l_systemdsysctl" || ! -x "$l_systemdsysctl" ]]; then
    echo "ERROR: systemd-sysctl not found" >&2
    exit 2
fi

map_cfg_path() {
    local l_in="$1"
    if [[ -n "$l_root" && "$l_in" != "${l_root}"* ]]; then
        printf '%s\n' "${l_root}${l_in}"
    else
        printf '%s\n' "$l_in"
    fi
}

# Ham thu thap cau hinh hieu luc (giong logic script audit):
# - liet ke file theo thu tu --cat-config + /etc/sysctl.conf + file sysctl cua UFW
# - gia tri cuoi cung = l_effective_persistent
# - a_etc_conflicts: cac file /etc/* dang dat gia tri SAI
# Duoc goi 2 lan: truoc khi sua va sau khi sua (de xac minh)
collect_effective_config() {
    local l_cat_config="" l_fname="" l_ufw_sysctl="" l_file="" l_resolved="" l_existing="" l_file_val="" l_rel_file=""
    a_files=()
    a_etc_conflicts=()
    l_effective_persistent="N/A"
    l_effective_file="none"

    add_cfg_file() {
        local l_candidate="$1" l_res="" l_prev=""
        [[ -f "$l_candidate" ]] || return 0
        l_res="$(readlink -e "$l_candidate" 2>/dev/null || true)"
        [[ -n "$l_res" && -f "$l_res" ]] || return 0
        for l_prev in "${a_files[@]+"${a_files[@]}"}"; do
            [[ "$l_prev" == "$l_res" ]] && return 0
        done
        a_files+=("$l_res")
    }

    if ! l_cat_config="$("$l_systemdsysctl" --cat-config 2>&1)"; then
        echo "ERROR: Cannot read sysctl configuration via systemd-sysctl: ${l_cat_config}" >&2
        return 2
    fi

    while IFS= read -r l_fname; do
        [[ -n "$l_fname" ]] || continue
        add_cfg_file "$(map_cfg_path "$l_fname")"
    done < <(printf '%s\n' "$l_cat_config" | sed -nE 's/^#[[:space:]]+(\/.*\.conf)$/\1/p')

    add_cfg_file "${l_root}/etc/sysctl.conf"

    if [[ -r "${l_root}/etc/default/ufw" ]]; then
        l_ufw_sysctl="$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ { gsub(/["'\''[:space:]]/, "", $2); print $2 }' "${l_root}/etc/default/ufw" | tail -n 1 || true)"
        if [[ -n "$l_ufw_sysctl" ]]; then
            add_cfg_file "$(map_cfg_path "$l_ufw_sysctl")"
        fi
    fi

    for l_file in "${a_files[@]+"${a_files[@]}"}"; do
        if [[ ! -r "$l_file" ]]; then
            echo "ERROR: Cannot read sysctl configuration file $l_file" >&2
            return 2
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

        if [[ "$l_file_val" != "$l_expected" && "$l_rel_file" == /etc/* ]]; then
            a_etc_conflicts+=("$l_file")
        fi
    done
    return 0
}

collect_effective_config

# Da dat ca runtime va persistent -> khong lam gi (idempotent)
if [[ "$l_initial_runtime" == "$l_expected" && "$l_effective_persistent" == "$l_expected" && ${#a_etc_conflicts[@]} -eq 0 ]]; then
    echo "CHANGED=false"
    echo "Parameter ${l_param} is already compliant (${l_expected})"
    exit 0
fi

# Tao thu muc backup va luu gia tri runtime cu
mkdir -p "$BACKUP_BASE"
BACKUP_DIR="$(mktemp -d "${BACKUP_BASE}/cis-${l_rule_id}.XXXXXXXX")"
printf '%s = %s\n' "$l_param" "$l_initial_runtime" > "${BACKUP_DIR}/runtime-before.txt"

# Ham backup file (moi file 1 lan) truoc khi sua
a_backed_up=()
backup_file_once() {
    local l_src="$1"
    local l_rel="${l_src#"${l_root}"}"
    local l_prev=""
    for l_prev in "${a_backed_up[@]+"${a_backed_up[@]}"}"; do
        [[ "$l_prev" == "$l_src" ]] && return 0
    done
    a_backed_up+=("$l_src")
    mkdir -p "${BACKUP_DIR}$(dirname "$l_rel")"
    cp -a "$l_src" "${BACKUP_DIR}${l_rel}"
}

# Voi moi file /etc/* co gia tri sai: comment dong do bang tien to
# '# CIS-1.5.2: ' (giu lai lich su), tu choi sua neu la symlink
for l_file in "${a_etc_conflicts[@]+"${a_etc_conflicts[@]}"}"; do
    if [[ -L "$l_file" ]]; then
        echo "ERROR: Refusing to modify symbolic link $l_file" >&2
        exit 2
    fi

    tmp_file="$(mktemp)"
    awk -v tag="# CIS-${l_rule_id}: " -v expected="$l_expected" '
        /^[[:space:]]*-?fs[./]protected_symlinks[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=/, "", line)
            sub(/[#;].*$/, "", line)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
            if (line != expected) {
                print tag $0
                next
            }
        }
        { print }
    ' "$l_file" > "$tmp_file"

    if ! cmp -s "$l_file" "$tmp_file"; then
        backup_file_once "$l_file"
        cat "$tmp_file" > "$l_file"
        echo "Commented conflicting setting in $l_file"
    fi
    rm -f "$tmp_file"
    tmp_file=""
done

# Dam bao file 60-fs_sysctl.conf hop le (khong phai symlink / thu muc)
mkdir -p "$SYSCTL_DIR"

if [[ -L "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file $CONFIG_FILE is a symbolic link" >&2
    exit 2
fi

if [[ -e "$CONFIG_FILE" && ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration path $CONFIG_FILE is not a regular file" >&2
    exit 2
fi

# Chua co file -> tao moi voi quyen 0644 va ghi dung 1 dong.
# Da co file -> neu gia tri khong dung (hoac bi khai bao nhieu lan __MULTI__)
# thi xoa moi dong fs.protected_symlinks cu va them dong dung o cuoi
if [[ ! -e "$CONFIG_FILE" ]]; then
    install -m 0644 /dev/null "$CONFIG_FILE"
    printf '%s\n' "${l_param} = ${l_expected}" > "$CONFIG_FILE"
else
    l_cfg_current="$(awk '
        /^[[:space:]]*-?fs[./]protected_symlinks[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=/, "", line)
            sub(/[#;].*$/, "", line)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
            val = line
            cnt++
        }
        END {
            if (cnt == 1) print val
            else if (cnt > 1) print "__MULTI__"
        }
    ' "$CONFIG_FILE")"

    if [[ "$l_cfg_current" != "$l_expected" ]]; then
        backup_file_once "$CONFIG_FILE"
        tmp_file="$(mktemp)"
        awk '!/^[[:space:]]*-?fs[./]protected_symlinks[[:space:]]*=/ { print }' "$CONFIG_FILE" > "$tmp_file"
        printf '%s\n' "${l_param} = ${l_expected}" >> "$tmp_file"
        cat "$tmp_file" > "$CONFIG_FILE"
        rm -f "$tmp_file"
        tmp_file=""
    fi
fi

# Ap dung NGAY vao kernel (khong can reboot)
if ! sysctl -w "${l_param}=${l_expected}" >/dev/null; then
    echo "ERROR: Failed to apply runtime sysctl ${l_param}=${l_expected}" >&2
    exit 2
fi

# Kiem tra lai runtime va persistent sau khi sua; sai -> ERROR
if ! l_after_runtime="$(sysctl -n "$l_param" 2>/dev/null | tr -d '[:space:]')" || [[ "$l_after_runtime" != "$l_expected" ]]; then
    echo "ERROR: Runtime verification failed for ${l_param} (got ${l_after_runtime:-N/A})" >&2
    exit 2
fi

collect_effective_config

if [[ "$l_effective_persistent" != "$l_expected" || ${#a_etc_conflicts[@]} -ne 0 ]]; then
    echo "ERROR: Persistent verification failed for ${l_param} (effective=${l_effective_persistent}, file=${l_effective_file})" >&2
    exit 2
fi

echo "BACKUP_DIR=${BACKUP_DIR}"
echo "CHANGED=true"
echo "Configured ${l_param} = ${l_expected}"
