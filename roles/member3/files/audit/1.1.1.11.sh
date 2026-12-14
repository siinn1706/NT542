#!/usr/bin/env bash
# CIS 1.1.1.11 - Ensure unused filesystems kernel modules are not available (Manual, read-only collector)

set -euo pipefail
export LC_ALL=C

KVER="${KVER:-$(uname -r)}"
if [[ -z "${FS_MOD_DIR:-}" ]]; then
    if [[ -d "/lib/modules/${KVER}/kernel/fs" ]]; then
        FS_MOD_DIR="/lib/modules/${KVER}/kernel/fs"
    elif [[ -d "/usr/lib/modules/${KVER}/kernel/fs" ]]; then
        FS_MOD_DIR="/usr/lib/modules/${KVER}/kernel/fs"
    else
        FS_MOD_DIR="/lib/modules/${KVER}/kernel/fs"
    fi
fi

FS_SAFE_DEFAULT="ext4 jbd2 mbcache vfat fat msdos overlay squashfs isofs fuse autofs4 binfmt_misc efivarfs nls_* mac_*"
FS_SAFE="$FS_SAFE_DEFAULT ${ALLOW_FS_MODULES:-}"
DEDICATED_FS_MODULES="${DEDICATED_FS_MODULES:-cramfs freevxfs hfs hfsplus jffs2 overlay squashfs udf usb_storage}"

norm() {
    local m="${1//-/_}"
    printf '%s\n' "${m%%.ko*}"
}

is_dedicated() {
    [[ " $DEDICATED_FS_MODULES " == *" $1 "* ]]
}

fstype_to_module() {
    case "$1" in
        ext2|ext3|ext4)     echo ext4 ;;
        vfat)               echo vfat ;;
        msdos)              echo msdos ;;
        iso9660)            echo isofs ;;
        nfs)                echo nfs ;;
        nfs4)               echo nfsv4 ;;
        cifs|smb3)          echo cifs ;;
        fuse|fuseblk|fuse.*) echo fuse ;;
        *)                  norm "$1" ;;
    esac
}

get_mounted_fstypes() {
    if [[ -n "${CIS_MOUNTED_FS_FILE:-}" ]]; then
        LC_ALL=C sort -u -- "$CIS_MOUNTED_FS_FILE" 2>/dev/null || true
    elif command -v findmnt >/dev/null 2>&1; then
        findmnt -rn -o FSTYPE 2>/dev/null | LC_ALL=C sort -u || true
    elif [[ -r /proc/mounts ]]; then
        awk '{print $3}' /proc/mounts 2>/dev/null | LC_ALL=C sort -u || true
    fi
}

get_lsmod_raw() {
    if [[ -n "${CIS_LSMOD_FILE:-}" ]]; then
        cat -- "$CIS_LSMOD_FILE" 2>/dev/null || true
    elif command -v lsmod >/dev/null 2>&1; then
        lsmod 2>/dev/null || true
    elif [[ -r /proc/modules ]]; then
        awk '{print $1, $2, $3}' /proc/modules 2>/dev/null || true
    fi
}

get_modprobe_cfg() {
    if [[ -n "${CIS_MODPROBE_CFG_FILE:-}" ]]; then
        cat -- "$CIS_MODPROBE_CFG_FILE" 2>/dev/null || true
    elif command -v modprobe >/dev/null 2>&1; then
        modprobe --showconfig 2>/dev/null || true
    fi
}

fs_all_modules() {
    [[ -d "$FS_MOD_DIR" ]] || return 0
    find "$FS_MOD_DIR" -type f -name '*.ko*' -printf '%f\n' 2>/dev/null \
        | while IFS= read -r f; do norm "$f"; done \
        | LC_ALL=C sort -u || true
}

with_deps() {
    declare -A seen=()
    local queue=("$@") m d deps_str
    while (( ${#queue[@]} > 0 )); do
        m="${queue[0]}"
        queue=("${queue[@]:1}")
        [[ -z "$m" || -n "${seen[$m]:-}" ]] && continue
        seen["$m"]=1
        if command -v modinfo >/dev/null 2>&1; then
            deps_str=$(modinfo -k "$KVER" -F depends "$m" 2>/dev/null || true)
            for d in ${deps_str//,/ }; do
                [[ -n "$d" ]] && queue+=("$(norm "$d")")
            done
        fi
    done
    if (( ${#seen[@]} > 0 )); then
        printf '%s\n' "${!seen[@]}"
    fi
}

print_header() {
    echo "Rule: 1.1.1.11 - Ensure unused filesystems kernel modules are not available"
    echo "Host: $(hostname 2>/dev/null || uname -n)"
    echo "TimestampUTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "Kernel: $KVER"
    echo "ModuleDir: $FS_MOD_DIR"
    echo "Mode: read-only"
}

print_header

if [[ ! -d "$FS_MOD_DIR" ]]; then
    echo "[MANUAL/N/A] $FS_MOD_DIR not found (container or kernel without modules)"
    exit 0
fi

if [[ ! -r "$FS_MOD_DIR" || ! -x "$FS_MOD_DIR" ]]; then
    echo "Unable to read $FS_MOD_DIR" >&2
    exit 2
fi

MODPROBE_CFG=$(get_modprobe_cfg)
LSMOD_RAW=$(get_lsmod_raw)
LSMOD=$(awk '!(NR==1 && $1=="Module") && $1!="" {print $1}' <<< "$LSMOD_RAW")
MOUNTED_FS=$(get_mounted_fstypes)

in_use_seeds=()
while IFS= read -r t; do
    [[ -n "$t" ]] && in_use_seeds+=("$(fstype_to_module "$t")")
done <<< "$MOUNTED_FS"

while IFS= read -r t; do
    [[ -n "$t" ]] && in_use_seeds+=("$(norm "$t")")
done < <(awk '!(NR==1 && $1=="Module") && $3>0 {print $1}' <<< "$LSMOD_RAW")

if (( ${#in_use_seeds[@]} > 0 )); then
    FS_IN_USE=$(with_deps "${in_use_seeds[@]}" | LC_ALL=C sort -u)
else
    FS_IN_USE=""
fi

is_protected() {
    local m="$1" pat
    if [[ -n "$FS_IN_USE" ]] && grep -qxF -- "$m" <<< "$FS_IN_USE"; then
        return 0
    fi
    for pat in $FS_SAFE; do
        # shellcheck disable=SC2053
        [[ "$m" == $pat ]] && return 0
    done
    return 1
}

mod_status() {
    local m="$1" re inst="no" bl="no" ld="no"
    re="${m//_/[-_]}"
    if grep -Eq "^[[:blank:]]*install[[:blank:]]+${re}[[:blank:]]+(/usr)?/bin/(false|true)([[:blank:]]*(#.*)?)?$" <<< "$MODPROBE_CFG"; then
        inst="yes"
    fi
    if grep -Eq "^[[:blank:]]*blacklist[[:blank:]]+${re}([[:blank:]]*(#.*)?)?$" <<< "$MODPROBE_CFG"; then
        bl="yes"
    fi
    if [[ -n "$LSMOD" ]] && grep -qxF -- "$m" <<< "$LSMOD"; then
        ld="yes"
    fi
    printf '%s %s %s\n' "$inst" "$bl" "$ld"
}

kept=()
disabled=()
open=()
dedicated=()

while IFS= read -r m; do
    [[ -n "$m" ]] || continue
    read -r inst bl ld < <(mod_status "$m")
    if is_protected "$m"; then
        kept+=("${m}$([[ "$ld" == "yes" ]] && echo '(loaded)' || true)")
    elif is_dedicated "$m"; then
        st="loadable"
        [[ "$inst" == "yes" && "$bl" == "yes" && "$ld" == "no" ]] && st="disabled"
        dedicated+=("${m}:${st}")
    elif [[ "$inst" == "yes" && "$bl" == "yes" && "$ld" == "no" ]]; then
        disabled+=("$m")
    else
        open+=("${m}$([[ "$ld" == "yes" ]] && echo '(loaded)' || true)")
    fi
done < <(fs_all_modules)

mounted_line=$(tr '\n' ' ' <<< "$MOUNTED_FS" | sed 's/ *$//')
inuse_line=$(tr '\n' ' ' <<< "$FS_IN_USE" | sed 's/ *$//')

echo "MountedFSTypes: ${mounted_line:-none}"
echo "InUseModules: ${inuse_line:-none}"
echo "Kept (${#kept[@]}): ${kept[*]:-none}"
echo "Disabled (${#disabled[@]}): ${disabled[*]:-none}"
echo "Dedicated (${#dedicated[@]}): ${dedicated[*]:-none}"
echo "LoadableUnused (${#open[@]}): ${open[*]:-none}"

if (( ${#open[@]} == 0 )); then
    echo "[MANUAL] AssessmentCandidate=PASS; 0 unused filesystem modules remain loadable (human confirmation required; read-only collector)"
else
    echo "[MANUAL] AssessmentCandidate=REVIEW_REQUIRED; ${#open[@]} unused filesystem modules are still loadable (read-only collector; no modules unloaded or modified)"
fi

exit 0
