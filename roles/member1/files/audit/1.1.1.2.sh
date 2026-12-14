#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 1.1.1.2 - Ensure freevxfs kernel module is not available
# Muc dich: kiem tra module filesystem 'freevxfs' co the duoc nap vao kernel khong.
# DAT (exit 0) khi: module khong co tren dia (absent), hoac co nhung da bi
#   blacklist + chan install va dang khong nap (disabled).
# KHONG DAT (exit 1): module dang nap / dang dung / built-in / chua chan du.
# LOI (exit 2): khong doc duoc thong tin he thong.
# Script CHI DOC, khong thay doi gi. Output dang KEY=VALUE cho Ansible parse.
# =============================================================================

# -e: loi la thoat; -u: dung bien chua khai bao la loi; -o pipefail: loi trong pipe cung tinh
# LC_ALL=C: output lenh bang tieng Anh, sap xep on dinh -> regex khong bi sai
# nullglob: glob khong khop thi tra ve rong (thay vi giu nguyen chuoi '*')
set -euo pipefail
export LC_ALL=C
shopt -s nullglob

# Thong tin rule: ten module va regex ten filesystem (dung khi doc /proc/mounts)
l_rule_id="1.1.1.2"
l_mod_name="freevxfs"
l_fs_regex="freevxfs|vxfs"

# CIS_TEST_ROOT: chi dung khi chay unit test (tests/baseline_test.py) de tro
# toi 1 cay thu muc gia lap. Chay that tren Victim thi bien nay rong -> dung '/'
l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"

# Cac duong dan he thong can doc:
#   /proc/modules      : danh sach module dang nap (ten, size, refcnt, holders)
#   /proc/mounts       : cac filesystem dang mount
#   /proc/filesystems  : filesystem kernel dang ho tro (ke ca built-in)
#   /sys/module        : thong tin module (refcnt, holders)
#   /usr/lib/modules, /lib/modules : file .ko cua module tren dia
PROC_MODULES="${l_root}/proc/modules"
PROC_MOUNTS="${l_root}/proc/mounts"
PROC_FILESYSTEMS="${l_root}/proc/filesystems"
SYS_MODULE_DIR="${l_root}/sys/module"
MOD_ROOT_USR="${l_root}/usr/lib/modules"
MOD_ROOT_LIB="${l_root}/lib/modules"

# Khong doc duoc /proc/modules -> khong ket luan duoc -> STATE=error, exit 2 (ERROR)
if [[ ! -r "$PROC_MODULES" ]]; then
    echo "ERROR: Cannot read $PROC_MODULES" >&2
    echo "MODULE=${l_mod_name}"
    echo "STATE=error"
    exit 2
fi

# Lay phien ban kernel dang chay (vd 6.8.0-1012-aws) de tim file modules.builtin
if ! l_kver="$(uname -r 2>/dev/null)" || [[ -z "$l_kver" ]]; then
    echo "ERROR: Cannot determine running kernel version" >&2
    echo "MODULE=${l_mod_name}"
    echo "STATE=error"
    exit 2
fi

# Cac co trang thai (mac dinh false):
#   exists          : co file .ko cua module tren dia
#   builtin         : module bien dich SAN trong kernel (khong go duoc)
#   loaded          : dang nap trong kernel
#   in_use          : dang duoc su dung (refcnt>0, co holder, hoac dang mount)
#   blacklisted     : co dong 'blacklist <mod>' trong modprobe
#   install_blocked : co dong 'install <mod> /bin/false' -> modprobe khong nap duoc
l_exists="false"
l_builtin="false"
l_loaded="false"
l_in_use="false"
l_mounted="false"
l_blacklisted="false"
l_install_blocked="false"
l_refcnt="0"
l_holders="-"
a_seen_dirs=()

# BUOC 1: Tim file module tren dia trong moi thu muc kernel.
# /lib thuong la symlink toi /usr/lib -> dung readlink -e de lay duong dan that
# va bo qua thu muc da xet (a_seen_dirs) de khong quet 2 lan.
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

    # Module co the nam trong thu muc rieng kernel/fs/<mod>/ ...
    l_fs_dir="${l_resolved}/kernel/fs/${l_mod_name}"
    if [[ -d "$l_fs_dir" ]] && [[ -n "$(ls -A "$l_fs_dir" 2>/dev/null || true)" ]]; then
        l_exists="true"
        break
    fi

    # ... hoac la file kernel/fs/<mod>.ko / <mod>.ko.zst (ban nen)
    a_ko=( "${l_resolved}/kernel/fs/${l_mod_name}.ko."* )
    if [[ -f "${l_resolved}/kernel/fs/${l_mod_name}.ko" ]] || (( ${#a_ko[@]} > 0 )); then
        l_exists="true"
        break
    fi
done

# BUOC 2: Kiem tra module co dang nap khong (cot 1 /proc/modules = ten module).
# Cot 3 = refcnt (so tham chieu), cot 4 = holders (module khac dang dung no).
# refcnt > 0 hoac co holder -> dang duoc dung (in_use)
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

# Kiem tra them refcnt trong /sys/module/<mod>/refcnt
if [[ -r "${SYS_MODULE_DIR}/${l_mod_name}/refcnt" ]]; then
    l_sys_refcnt="$(tr -d '[:space:]' < "${SYS_MODULE_DIR}/${l_mod_name}/refcnt" 2>/dev/null || true)"
    if [[ -n "$l_sys_refcnt" && "$l_sys_refcnt" != "0" ]]; then
        l_in_use="true"
    fi
fi

# Thu muc holders khong rong -> co module khac phu thuoc -> in_use
if [[ -d "${SYS_MODULE_DIR}/${l_mod_name}/holders" ]] && [[ -n "$(ls -A "${SYS_MODULE_DIR}/${l_mod_name}/holders" 2>/dev/null || true)" ]]; then
    l_in_use="true"
fi

# Co filesystem loai nay dang duoc mount (cot 3 /proc/mounts = loai fs) -> in_use
if [[ -r "$PROC_MOUNTS" ]]; then
    if awk -v re="^(${l_fs_regex})$" '$3 ~ re { found=1; exit } END { exit(found ? 0 : 1) }' "$PROC_MOUNTS"; then
        l_mounted="true"
        l_in_use="true"
    fi
fi

# BUOC 3: Module co bi build san (built-in) vao kernel khong?
# modules.builtin liet ke cac module da bien dich lien vao kernel
for l_builtin_file in "${MOD_ROOT_USR}/${l_kver}/modules.builtin" "${MOD_ROOT_LIB}/${l_kver}/modules.builtin"; do
    if [[ -r "$l_builtin_file" ]] && grep -Eq "(^|/)${l_mod_name}\.ko(\.[^[:space:]]+)?$" "$l_builtin_file"; then
        l_builtin="true"
        break
    fi
done

# Khong nap dang module ma /proc/filesystems van co loai fs nay -> built-in
if [[ "$l_loaded" == "false" && -r "$PROC_FILESYSTEMS" ]]; then
    if grep -Eq "^[[:space:]]*(nodev[[:space:]]+)?(${l_fs_regex})[[:space:]]*$" "$PROC_FILESYSTEMS"; then
        l_builtin="true"
    fi
fi

# BUOC 4: Doc cau hinh modprobe HOP NHAT (tat ca file /etc/modprobe.d, /lib/modprobe.d...)
# Dung --showconfig thay vi grep tung file -> phan anh dung cai modprobe that su ap dung
if ! l_modcfg="$(modprobe --showconfig 2>&1)"; then
    echo "ERROR: Cannot read modprobe configuration for ${l_rule_id}: ${l_modcfg}" >&2
    echo "MODULE=${l_mod_name}"
    echo "STATE=error"
    exit 2
fi

# blacklist <mod>: khong tu dong nap module theo alias
if grep -Eq "^blacklist[[:space:]]+${l_mod_name}[[:space:]]*$" <<< "$l_modcfg"; then
    l_blacklisted="true"
fi

# install <mod> /bin/false: moi lan 'modprobe <mod>' se chay /bin/false thay vi nap
# -> chan nap thu cong. Lay dong install CUOI CUNG vi dong sau ghi de dong truoc
l_last_install="$(grep -E "^install[[:space:]]+${l_mod_name}[[:space:]]+" <<< "$l_modcfg" | tail -n 1 || true)"
if [[ -n "$l_last_install" ]] && grep -Eq "^install[[:space:]]+${l_mod_name}[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$" <<< "$l_last_install"; then
    l_install_blocked="true"
fi

# BUOC 5: KET LUAN (thu tu uu tien tu nghiem trong nhat):
#   builtin   -> FAIL, can xu ly thu cong (doi kernel)
#   in_use    -> FAIL, can xu ly thu cong (dang dung, khong tu go)
#   loaded    -> FAIL (dang nap nhung khong ai dung -> remediation go duoc)
#   absent    -> PASS (khong co module tren dia)
#   disabled  -> PASS (co tren dia nhung da blacklist + install /bin/false)
#   available -> FAIL (co tren dia, chua chan day du)
if [[ "$l_builtin" == "true" ]]; then
    l_state="builtin"
    l_intervention="manual_kernel_builtin"
    l_details="Module ${l_mod_name} is built into kernel ${l_kver}"
    l_rc=1
elif [[ "$l_in_use" == "true" ]]; then
    l_state="in_use"
    l_intervention="manual_module_in_use"
    l_details="Module ${l_mod_name} is in use (refcnt=${l_refcnt}, holders=${l_holders}, mounted=${l_mounted})"
    l_rc=1
elif [[ "$l_loaded" == "true" ]]; then
    l_state="loaded"
    l_intervention="none"
    l_details="Module ${l_mod_name} is loaded with refcnt=${l_refcnt}"
    l_rc=1
elif [[ "$l_exists" == "false" ]]; then
    l_state="absent"
    l_intervention="none"
    l_details="Module ${l_mod_name} is not present in kernel module directories"
    l_rc=0
elif [[ "$l_blacklisted" == "true" && "$l_install_blocked" == "true" ]]; then
    l_state="disabled"
    l_intervention="none"
    l_details="Module ${l_mod_name} is unloaded, blacklisted, and install-blocked"
    l_rc=0
else
    l_state="available"
    l_intervention="none"
    l_details="Module ${l_mod_name} exists on disk without full blacklist/install block"
    l_rc=1
fi

# In ket qua dang KEY=VALUE; file <rule>_check.yml dung regex de tach tung gia tri
printf 'MODULE=%s\n' "$l_mod_name"
printf 'STATE=%s\n' "$l_state"
printf 'EXISTS=%s\n' "$l_exists"
printf 'BUILTIN=%s\n' "$l_builtin"
printf 'LOADED=%s\n' "$l_loaded"
printf 'IN_USE=%s\n' "$l_in_use"
printf 'MOUNTED=%s\n' "$l_mounted"
printf 'BLACKLISTED=%s\n' "$l_blacklisted"
printf 'INSTALL_BLOCKED=%s\n' "$l_install_blocked"
printf 'INTERVENTION=%s\n' "$l_intervention"
printf 'DETAILS=%s\n' "$l_details"

# Ma thoat: 0 = PASS, 1 = FAIL, 2 = ERROR
exit "$l_rc"
