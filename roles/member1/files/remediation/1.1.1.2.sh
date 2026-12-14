#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 1.1.1.2 - Vo hieu hoa kernel module 'freevxfs'
# Cac buoc:
#   1. Thu thap trang thai (giong audit): co tren dia? dang nap? dang dung? built-in?
#   2. Neu built-in hoac dang dung -> DUNG, exit 3 (yeu cau xu ly thu cong)
#   3. Neu dang nap -> go module khoi kernel (lenh go thuong, roi lenh go cuong che)
#   4. Ghi /etc/modprobe.d/60-freevxfs.conf: 'install freevxfs /bin/false' + 'blacklist freevxfs'
#      va comment cac dong install khac cua module trong /etc/modprobe.d
#   5. Kiem tra lai sau khi sua
# Moi file truoc khi sua deu duoc backup vao /var/backups/cis-1.1.1.2.*
# Ma thoat: 0 = thanh cong / da dat, 2 = loi, 3 = can can thiep thu cong
# =============================================================================

# Che do an toan: loi la dung (-e), cam bien chua khai bao (-u), loi trong pipe (pipefail)
set -euo pipefail
export LC_ALL=C
shopt -s nullglob

# Thong tin rule: module can vo hieu hoa
l_rule_id="1.1.1.2"
l_mod_name="freevxfs"
l_fs_regex="freevxfs|vxfs"

# CIS_TEST_ROOT chi dung cho unit test (cay thu muc gia lap). Chay that = rong
l_root="${CIS_TEST_ROOT:-}"
if [[ -n "$l_root" ]]; then
    l_root="$(readlink -e "$l_root" 2>/dev/null || printf '%s' "$l_root")"
    l_root="${l_root%/}"
fi

# Chay that thi bat buoc la root (de go module va ghi /etc/modprobe.d)
if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

PROC_MODULES="${l_root}/proc/modules"
PROC_MOUNTS="${l_root}/proc/mounts"
PROC_FILESYSTEMS="${l_root}/proc/filesystems"
SYS_MODULE_DIR="${l_root}/sys/module"
MOD_ROOT_USR="${l_root}/usr/lib/modules"
MOD_ROOT_LIB="${l_root}/lib/modules"
# CONFIG_FILE: file cau hinh rieng cho rule, vd /etc/modprobe.d/60-cramfs.conf
# BACKUP_BASE: noi luu ban sao file truoc khi sua (de khoi phuc khi can)
MODPROBE_DIR="${l_root}/etc/modprobe.d"
CONFIG_FILE="${MODPROBE_DIR}/60-${l_mod_name}.conf"
BACKUP_BASE="${l_root}/var/backups"

if [[ ! -r "$PROC_MODULES" ]]; then
    echo "ERROR: Cannot read $PROC_MODULES" >&2
    exit 2
fi

if ! l_kver="$(uname -r 2>/dev/null)" || [[ -z "$l_kver" ]]; then
    echo "ERROR: Cannot determine running kernel version" >&2
    exit 2
fi

tmp_file=""
# trap EXIT: du script ket thuc kieu gi cung xoa file tam
trap 'rm -f "${tmp_file:-}"' EXIT

BACKUP_DIR=""
a_backed_up=()

l_loaded="false"
l_in_use="false"
l_mounted="false"
l_refcnt="0"
l_holders="-"

# Ham doc TRANG THAI RUNTIME cua module: co dang nap (loaded)? co dang
# duoc dung (in_use: refcnt>0, co holder, dang mount)? Goi lai nhieu lan
# de kiem tra truoc va sau khi go module.
inspect_runtime_state() {
    local l_mod_row="" l_sys_refcnt=""
    l_loaded="false"
    l_in_use="false"
    l_mounted="false"
    l_refcnt="0"
    l_holders="-"

    if l_mod_row="$(awk -v mod="$l_mod_name" '$1 == mod { print $3 "|" $4; found=1; exit } END { if (!found) exit 1 }' "$PROC_MODULES")"; then
        l_loaded="true"
        l_refcnt="${l_mod_row%%|*}"
        l_holders="${l_mod_row#*|}"
        if [[ ! "$l_refcnt" =~ ^[0-9]+$ ]] || (( l_refcnt > 0 )); then
            l_in_use="true"
        fi
        if [[ -n "$l_holders" && "$l_holders" != "-" ]]; then
            l_in_use="true"
        fi
    fi

    if [[ -r "${SYS_MODULE_DIR}/${l_mod_name}/refcnt" ]]; then
        l_sys_refcnt="$(tr -d '[:space:]' < "${SYS_MODULE_DIR}/${l_mod_name}/refcnt" 2>/dev/null || true)"
        if [[ -n "$l_sys_refcnt" && "$l_sys_refcnt" != "0" ]]; then
            l_in_use="true"
        fi
    fi

    if [[ -d "${SYS_MODULE_DIR}/${l_mod_name}/holders" ]] && [[ -n "$(ls -A "${SYS_MODULE_DIR}/${l_mod_name}/holders" 2>/dev/null || true)" ]]; then
        l_in_use="true"
    fi

    if [[ -r "$PROC_MOUNTS" ]]; then
        if awk -v re="^(${l_fs_regex})$" '$3 ~ re { found=1; exit } END { exit(found ? 0 : 1) }' "$PROC_MOUNTS"; then
            l_mounted="true"
            l_in_use="true"
        fi
    fi
}

l_exists="false"
l_builtin="false"
l_blacklisted="false"
l_install_blocked="false"
a_seen_dirs=()

# Tim file .ko cua module tren dia (giong script audit)
for l_kdir in "${MOD_ROOT_USR}"/* "${MOD_ROOT_LIB}"/*; do
    [[ -d "$l_kdir" ]] || continue
    l_resolved="$(readlink -e "$l_kdir" 2>/dev/null || true)"
    [[ -n "$l_resolved" && -d "$l_resolved" ]] || continue

    l_seen="false"
    for l_prev in "${a_seen_dirs[@]+"${a_seen_dirs[@]}"}"; do
        if [[ "$l_prev" == "$l_resolved" ]]; then
            l_seen="true"
            break
        fi
    done
    [[ "$l_seen" == "true" ]] && continue
    a_seen_dirs+=("$l_resolved")

    l_fs_dir="${l_resolved}/kernel/fs/${l_mod_name}"
    if [[ -d "$l_fs_dir" ]] && [[ -n "$(ls -A "$l_fs_dir" 2>/dev/null || true)" ]]; then
        l_exists="true"
        break
    fi

    a_ko=( "${l_resolved}/kernel/fs/${l_mod_name}.ko."* )
    if [[ -f "${l_resolved}/kernel/fs/${l_mod_name}.ko" ]] || (( ${#a_ko[@]} > 0 )); then
        l_exists="true"
        break
    fi
done

inspect_runtime_state
# Luu trang thai BAN DAU de ghi vao file backup
l_initial_loaded="$l_loaded"
l_initial_refcnt="$l_refcnt"
l_initial_holders="$l_holders"
l_initial_mounted="$l_mounted"

# Kiem tra module co built-in trong kernel khong
for l_builtin_file in "${MOD_ROOT_USR}/${l_kver}/modules.builtin" "${MOD_ROOT_LIB}/${l_kver}/modules.builtin"; do
    if [[ -r "$l_builtin_file" ]] && grep -Eq "(^|/)${l_mod_name}\.ko(\.[^[:space:]]+)?$" "$l_builtin_file"; then
        l_builtin="true"
        break
    fi
done

if [[ "$l_loaded" == "false" && -r "$PROC_FILESYSTEMS" ]]; then
    if grep -Eq "^[[:space:]]*(nodev[[:space:]]+)?(${l_fs_regex})[[:space:]]*$" "$PROC_FILESYSTEMS"; then
        l_builtin="true"
    fi
fi

# Doc cau hinh modprobe hop nhat de biet da blacklist / install-block chua
if ! l_modcfg="$(modprobe --showconfig 2>&1)"; then
    echo "ERROR: Cannot read modprobe configuration for ${l_rule_id}: ${l_modcfg}" >&2
    exit 2
fi

if grep -Eq "^blacklist[[:space:]]+${l_mod_name}[[:space:]]*$" <<< "$l_modcfg"; then
    l_blacklisted="true"
fi

l_last_install="$(grep -E "^install[[:space:]]+${l_mod_name}[[:space:]]+" <<< "$l_modcfg" | tail -n 1 || true)"
if [[ -n "$l_last_install" ]] && grep -Eq "^install[[:space:]]+${l_mod_name}[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$" <<< "$l_last_install"; then
    l_install_blocked="true"
fi

# AN TOAN: built-in -> khong the go bang modprobe -> exit 3 (can can thiep thu cong)
if [[ "$l_builtin" == "true" ]]; then
    echo "MANUAL INTERVENTION REQUIRED: kernel module '$l_mod_name' is built into the running kernel (${l_kver}) and cannot be unloaded or disabled via modprobe." >&2
    exit 3
fi

# AN TOAN: module dang duoc dung -> KHONG tu dong go (co the lam hong he thong)
if [[ "$l_in_use" == "true" ]]; then
    echo "MANUAL INTERVENTION REQUIRED: kernel module '$l_mod_name' is currently in use (refcnt=${l_refcnt}, holders=${l_holders}, mounted=${l_mounted}). Refusing to unload module or alter modprobe config automatically." >&2
    exit 3
fi

# Khong co module tren may -> da dat, khong can lam gi (idempotent)
if [[ "$l_loaded" == "false" && "$l_exists" == "false" ]]; then
    echo "CHANGED=false"
    echo "Module '$l_mod_name' is not available on this system; no remediation needed."
    exit 0
fi

# Da go + da blacklist + da chan install -> da dat, thoat
if [[ "$l_loaded" == "false" && "$l_blacklisted" == "true" && "$l_install_blocked" == "true" ]]; then
    echo "CHANGED=false"
    echo "Module '$l_mod_name' is already unloaded and disabled."
    exit 0
fi

# Tao thu muc backup /var/backups/cis-<rule>.XXXXXXXX (chi tao 1 lan khi
# that su can sua) va ghi lai trang thai runtime ban dau cua module
ensure_backup_dir() {
    if [[ -z "$BACKUP_DIR" ]]; then
        mkdir -p "$BACKUP_BASE"
        BACKUP_DIR="$(mktemp -d "${BACKUP_BASE}/cis-${l_rule_id}.XXXXXXXX")"
        {
            printf 'MODULE=%s\n' "$l_mod_name"
            printf 'LOADED=%s\n' "$l_initial_loaded"
            printf 'REFCNT=%s\n' "$l_initial_refcnt"
            printf 'HOLDERS=%s\n' "$l_initial_holders"
            printf 'MOUNTED=%s\n' "$l_initial_mounted"
        } > "${BACKUP_DIR}/runtime-before.txt"
    fi
}

# Sao luu 1 file vao thu muc backup (giu nguyen cay thu muc, cp -a giu quyen/owner).
# Moi file chi backup 1 lan du bi sua nhieu lan.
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

# Co danh dau co thay doi gi tren he thong khong
l_changed="false"

# BUOC 1: Neu module dang nap -> go ra khoi kernel.
# Kiem tra lai in_use ngay truoc khi go (tranh race condition).
if [[ "$l_loaded" == "true" ]]; then
    inspect_runtime_state
    if [[ "$l_in_use" == "true" ]]; then
        echo "MANUAL INTERVENTION REQUIRED: kernel module '$l_mod_name' became active before unload (refcnt=${l_refcnt}, holders=${l_holders}, mounted=${l_mounted})." >&2
        exit 3
    fi

    ensure_backup_dir
    # Go module khoi kernel; neu chua go duoc thi thu lenh go cuong che ben duoi
    modprobe -r "$l_mod_name" 2>/dev/null || true
    inspect_runtime_state

    if [[ "$l_loaded" == "true" ]]; then
        if [[ "$l_in_use" == "true" ]]; then
            echo "MANUAL INTERVENTION REQUIRED: kernel module '$l_mod_name' is in use (refcnt=${l_refcnt}, holders=${l_holders}, mounted=${l_mounted})." >&2
            exit 3
        fi
        rmmod "$l_mod_name" 2>/dev/null || true
        inspect_runtime_state
    fi

    if [[ "$l_loaded" == "true" ]]; then
        echo "ERROR: Failed to unload kernel module '$l_mod_name'" >&2
        exit 2
    fi
    l_changed="true"
fi

# BUOC 2: Cau hinh modprobe de module KHONG THE nap lai (ke ca sau reboot)
if [[ "$l_exists" == "true" || "$l_initial_loaded" == "true" ]]; then
    mkdir -p "$MODPROBE_DIR"

    # Chong tan cong symlink: khong ghi vao file cau hinh neu no la symlink
    if [[ -L "$CONFIG_FILE" ]]; then
        echo "ERROR: Configuration file $CONFIG_FILE is a symbolic link" >&2
        exit 2
    fi

    if [[ -e "$CONFIG_FILE" && ! -f "$CONFIG_FILE" ]]; then
        echo "ERROR: Configuration path $CONFIG_FILE is not a regular file" >&2
        exit 2
    fi

    # Quet moi file .conf: dong 'install <mod> <lenh khac>' (cho phep nap module)
    # se bi COMMENT lai bang tien to '# CIS-<rule>: ' (khong xoa, de truy vet).
    # Chi ghi file khi noi dung thay doi (cmp), va backup truoc khi ghi.
    for l_file in "${MODPROBE_DIR}"/*.conf; do
        [[ -f "$l_file" && ! -L "$l_file" ]] || continue
        if [[ ! -r "$l_file" ]]; then
            echo "ERROR: Cannot read $l_file" >&2
            exit 2
        fi

        tmp_file="$(mktemp)"
        awk -v mod="$l_mod_name" -v tag="# CIS-${l_rule_id}: " '
            $0 ~ "^[[:space:]]*install[[:space:]]+" mod "[[:space:]]+" &&
            $0 !~ "^[[:space:]]*install[[:space:]]+" mod "[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$" {
                print tag $0
                next
            }
            { print }
        ' "$l_file" > "$tmp_file"

        if ! cmp -s "$l_file" "$tmp_file"; then
            ensure_backup_dir
            backup_file_once "$l_file"
            cat "$tmp_file" > "$l_file"
            l_changed="true"
        fi
        rm -f "$tmp_file"
        tmp_file=""
    done

    # Dam bao file 60-<mod>.conf co du 2 dong:
    #   install <mod> /bin/false  -> chan modprobe nap module
    #   blacklist <mod>           -> chan tu dong nap theo alias
    # Thieu dong nao thi them dong do (backup file truoc khi sua)
    l_need_install="false"
    l_need_blacklist="false"
    if [[ ! -e "$CONFIG_FILE" ]]; then
        l_need_install="true"
        l_need_blacklist="true"
        install -m 0644 /dev/null "$CONFIG_FILE"
        l_changed="true"
    else
        if ! grep -Eq "^[[:space:]]*install[[:space:]]+${l_mod_name}[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$" "$CONFIG_FILE"; then
            l_need_install="true"
        fi
        if ! grep -Eq "^[[:space:]]*blacklist[[:space:]]+${l_mod_name}[[:space:]]*$" "$CONFIG_FILE"; then
            l_need_blacklist="true"
        fi
        if [[ "$l_need_install" == "true" || "$l_need_blacklist" == "true" ]]; then
            ensure_backup_dir
            backup_file_once "$CONFIG_FILE"
        fi
    fi

    if [[ "$l_need_install" == "true" ]]; then
        printf '%s\n' "install ${l_mod_name} /bin/false" >> "$CONFIG_FILE"
        l_changed="true"
    fi

    if [[ "$l_need_blacklist" == "true" ]]; then
        printf '%s\n' "blacklist ${l_mod_name}" >> "$CONFIG_FILE"
        l_changed="true"
    fi
fi

inspect_runtime_state
if [[ "$l_loaded" == "true" ]]; then
    # BUOC 3: KIEM TRA SAU KHI SUA: module khong con nap, modprobe da
    # blacklist va install-block co hieu luc. Sai bat ky dieu gi -> exit 2 (ERROR)
    echo "ERROR: Post-remediation check failed: '$l_mod_name' is still loaded" >&2
    exit 2
fi

if [[ "$l_exists" == "true" || "$l_initial_loaded" == "true" ]]; then
    if ! l_post_cfg="$(modprobe --showconfig 2>&1)"; then
        echo "ERROR: Cannot verify modprobe configuration after remediation: ${l_post_cfg}" >&2
        exit 2
    fi

    if ! grep -Eq "^blacklist[[:space:]]+${l_mod_name}[[:space:]]*$" <<< "$l_post_cfg"; then
        echo "ERROR: Post-remediation check failed: '$l_mod_name' is not blacklisted" >&2
        exit 2
    fi

    l_post_install="$(grep -E "^install[[:space:]]+${l_mod_name}[[:space:]]+" <<< "$l_post_cfg" | tail -n 1 || true)"
    if [[ -z "$l_post_install" ]] || ! grep -Eq "^install[[:space:]]+${l_mod_name}[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$" <<< "$l_post_install"; then
        echo "ERROR: Post-remediation check failed: install block for '$l_mod_name' is not effective" >&2
        exit 2
    fi
fi

# In vi tri backup va co CHANGED de Ansible / nguoi doc log biet da thay doi gi
if [[ -n "$BACKUP_DIR" ]]; then
    echo "BACKUP_DIR=${BACKUP_DIR}"
fi
echo "CHANGED=${l_changed}"
echo "Configured kernel module '${l_mod_name}' disabled"
