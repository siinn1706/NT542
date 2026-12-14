#!/usr/bin/env bash

set -euo pipefail
export LC_ALL=C
shopt -s nullglob

l_rule_id="1.1.1.2"
l_mod_name="freevxfs"
l_fs_regex="freevxfs|vxfs"

l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"

PROC_MODULES="${l_root}/proc/modules"
PROC_MOUNTS="${l_root}/proc/mounts"
PROC_FILESYSTEMS="${l_root}/proc/filesystems"
SYS_MODULE_DIR="${l_root}/sys/module"
MOD_ROOT_USR="${l_root}/usr/lib/modules"
MOD_ROOT_LIB="${l_root}/lib/modules"

if [[ ! -r "$PROC_MODULES" ]]; then
    echo "ERROR: Cannot read $PROC_MODULES" >&2
    echo "MODULE=${l_mod_name}"
    echo "STATE=error"
    exit 2
fi

if ! l_kver="$(uname -r 2>/dev/null)" || [[ -z "$l_kver" ]]; then
    echo "ERROR: Cannot determine running kernel version" >&2
    echo "MODULE=${l_mod_name}"
    echo "STATE=error"
    exit 2
fi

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

if ! l_modcfg="$(modprobe --showconfig 2>&1)"; then
    echo "ERROR: Cannot read modprobe configuration for ${l_rule_id}: ${l_modcfg}" >&2
    echo "MODULE=${l_mod_name}"
    echo "STATE=error"
    exit 2
fi

if grep -Eq "^blacklist[[:space:]]+${l_mod_name}[[:space:]]*$" <<< "$l_modcfg"; then
    l_blacklisted="true"
fi

l_last_install="$(grep -E "^install[[:space:]]+${l_mod_name}[[:space:]]+" <<< "$l_modcfg" | tail -n 1 || true)"
if [[ -n "$l_last_install" ]] && grep -Eq "^install[[:space:]]+${l_mod_name}[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$" <<< "$l_last_install"; then
    l_install_blocked="true"
fi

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

exit "$l_rc"
