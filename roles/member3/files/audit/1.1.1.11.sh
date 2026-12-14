#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 1.1.1.11 - Module kernel filesystem KHONG dung phai bi vo hieu hoa (Manual)
# Day la COLLECTOR CHI DOC: khong go/sua module nao, chi thu thap va phan loai
# de nguoi danh gia (sinh vien/giang vien) xac nhan bang tay.
# Phan loai moi module trong /lib/modules/<kernel>/kernel/fs thanh 4 nhom:
#   Kept           : dang dung (dang mount / dang load co nguoi dung) hoac nam
#                    trong danh sach an toan (FS_SAFE) -> giu nguyen
#   Disabled       : da co ca dong 'install <mod> /bin/false' + 'blacklist <mod>'
#                    va khong dang load -> da dat
#   Dedicated      : module da co rule CIS rieng (1.1.1.1..1.1.1.10, member1 lo)
#                    -> chi bao cao, khong tinh vao rule nay
#   LoadableUnused : khong dung nhung van load duoc -> can xem xet
# Luon exit 0 (rule Manual); ket luan nam o dong '[MANUAL] AssessmentCandidate=...'
# exit 2 neu khong doc duoc thu muc module.
# =============================================================================
# CIS 1.1.1.11 - Ensure unused filesystems kernel modules are not available (Manual, read-only collector)

# -e: dung khi loi, -u: bien chua gan la loi, pipefail: loi trong pipe khong bi nuot
# LC_ALL=C: sort/grep on dinh, khong phu thuoc ngon ngu he thong
set -euo pipefail
export LC_ALL=C

# Xac dinh phien ban kernel va thu muc chua module filesystem.
# Ubuntu co the dat o /lib/modules hoac /usr/lib/modules; FS_MOD_DIR cho phep test ghi de.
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

# FS_SAFE: danh sach module KHONG BAO GIO de xuat tat vi he thong can (ext4 cho root,
# vfat cho /boot/efi, overlay/squashfs cho snap/docker, nls_* bang ma ky tu...).
# ALLOW_FS_MODULES: them module an toan tu ben ngoai.
# DEDICATED_FS_MODULES: cac module da co rule CIS rieng -> tach nhom de khong trung lap.
FS_SAFE_DEFAULT="ext4 jbd2 mbcache vfat fat msdos overlay squashfs isofs fuse autofs4 binfmt_misc efivarfs nls_* mac_*"
FS_SAFE="$FS_SAFE_DEFAULT ${ALLOW_FS_MODULES:-}"
DEDICATED_FS_MODULES="${DEDICATED_FS_MODULES:-cramfs freevxfs hfs hfsplus jffs2 overlay squashfs udf usb_storage}"

# norm: chuan hoa ten module: doi '-' thanh '_' va bo duoi .ko/.ko.zst/.ko.xz
norm() {
    local m="${1//-/_}"
    printf '%s\n' "${m%%.ko*}"
}

# is_dedicated: module co nam trong danh sach co rule rieng khong (so khop ca tu)
is_dedicated() {
    [[ " $DEDICATED_FS_MODULES " == *" $1 "* ]]
}

# fstype_to_module: doi ten loai filesystem dang mount -> ten module kernel tuong ung
# (vd: ext2/ext3/ext4 deu do module ext4 xu ly, iso9660 -> isofs)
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

# get_mounted_fstypes: lay danh sach loai FS dang mount (findmnt, du phong /proc/mounts).
# CIS_MOUNTED_FS_FILE: file gia lap cho test.
get_mounted_fstypes() {
    if [[ -n "${CIS_MOUNTED_FS_FILE:-}" ]]; then
        LC_ALL=C sort -u -- "$CIS_MOUNTED_FS_FILE" 2>/dev/null || true
    elif command -v findmnt >/dev/null 2>&1; then
        findmnt -rn -o FSTYPE 2>/dev/null | LC_ALL=C sort -u || true
    elif [[ -r /proc/mounts ]]; then
        awk '{print $3}' /proc/mounts 2>/dev/null | LC_ALL=C sort -u || true
    fi
}

# get_lsmod_raw: lay danh sach module dang load (lsmod, du phong /proc/modules).
# CIS_LSMOD_FILE: file gia lap cho test.
get_lsmod_raw() {
    if [[ -n "${CIS_LSMOD_FILE:-}" ]]; then
        cat -- "$CIS_LSMOD_FILE" 2>/dev/null || true
    elif command -v lsmod >/dev/null 2>&1; then
        lsmod 2>/dev/null || true
    elif [[ -r /proc/modules ]]; then
        awk '{print $1, $2, $3}' /proc/modules 2>/dev/null || true
    fi
}

# get_modprobe_cfg: lay cau hinh modprobe da gop (modprobe --showconfig) de biet
# module nao da co 'install ... /bin/false' va 'blacklist'.
# CIS_MODPROBE_CFG_FILE: file gia lap cho test.
get_modprobe_cfg() {
    if [[ -n "${CIS_MODPROBE_CFG_FILE:-}" ]]; then
        cat -- "$CIS_MODPROBE_CFG_FILE" 2>/dev/null || true
    elif command -v modprobe >/dev/null 2>&1; then
        modprobe --showconfig 2>/dev/null || true
    fi
}

# fs_all_modules: liet ke tat ca file .ko* trong thu muc fs -> danh sach ten module
fs_all_modules() {
    [[ -d "$FS_MOD_DIR" ]] || return 0
    find "$FS_MOD_DIR" -type f -name '*.ko*' -printf '%f\n' 2>/dev/null \
        | while IFS= read -r f; do norm "$f"; done \
        | LC_ALL=C sort -u || true
}

# with_deps: tu danh sach module 'hat giong' dang dung, tim them tat ca module phu thuoc
# (modinfo -F depends) theo kieu duyet BFS (hang doi + tap 'seen').
# Vi du ext4 phu thuoc jbd2, mbcache -> ca 3 deu duoc coi la dang dung, khong duoc tat.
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

# print_header: in thong tin chung (rule, host, thoi gian UTC, kernel, che do read-only)
print_header() {
    echo "Rule: 1.1.1.11 - Ensure unused filesystems kernel modules are not available"
    echo "Host: $(hostname 2>/dev/null || uname -n)"
    echo "TimestampUTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "Kernel: $KVER"
    echo "ModuleDir: $FS_MOD_DIR"
    echo "Mode: read-only"
}

print_header

# Container hoac kernel khong co thu muc module -> rule khong ap dung (N/A), exit 0
if [[ ! -d "$FS_MOD_DIR" ]]; then
    echo "[MANUAL/N/A] $FS_MOD_DIR not found (container or kernel without modules)"
    exit 0
fi

# Co thu muc nhung khong doc duoc -> ERROR (exit 2)
if [[ ! -r "$FS_MOD_DIR" || ! -x "$FS_MOD_DIR" ]]; then
    echo "Unable to read $FS_MOD_DIR" >&2
    exit 2
fi

# Thu thap du lieu 1 lan, luu vao bien de dung lai nhieu lan.
# LSMOD: chi lay cot ten module, bo dong tieu de 'Module'.
MODPROBE_CFG=$(get_modprobe_cfg)
LSMOD_RAW=$(get_lsmod_raw)
LSMOD=$(awk '!(NR==1 && $1=="Module") && $1!="" {print $1}' <<< "$LSMOD_RAW")
MOUNTED_FS=$(get_mounted_fstypes)

# Tao danh sach module 'hat giong' dang dung:
#   (1) module cua cac filesystem dang mount
in_use_seeds=()
while IFS= read -r t; do
    [[ -n "$t" ]] && in_use_seeds+=("$(fstype_to_module "$t")")
done <<< "$MOUNTED_FS"

# (2) module dang load va co module khac dang dung no (cot "Used by" > 0)
while IFS= read -r t; do
    [[ -n "$t" ]] && in_use_seeds+=("$(norm "$t")")
done < <(awk '!(NR==1 && $1=="Module") && $3>0 {print $1}' <<< "$LSMOD_RAW")

# Mo rong hat giong kem toan bo module phu thuoc -> FS_IN_USE
if (( ${#in_use_seeds[@]} > 0 )); then
    FS_IN_USE=$(with_deps "${in_use_seeds[@]}" | LC_ALL=C sort -u)
else
    FS_IN_USE=""
fi

# is_protected: module duoc bao ve (khong de xuat tat) neu dang dung hoac khop FS_SAFE
# (FS_SAFE ho tro wildcard nhu nls_*, nen dung so khop glob)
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

# mod_status: tra ve 3 co 'inst bl ld' cho 1 module:
#   inst = da co 'install <mod> /bin/false|/bin/true' (chan nap module)
#   bl   = da co 'blacklist <mod>' (chan tu dong nap theo alias)
#   ld   = module dang load trong kernel
# re: cho phep ten trong cau hinh dung '-' hoac '_' deu khop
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

# 4 mang ket qua tuong ung 4 nhom phan loai
kept=()
disabled=()
open=()
dedicated=()

# Duyet tung module fs va phan loai theo thu tu uu tien:
#   bao ve -> Kept; co rule rieng -> Dedicated; da tat du 2 dong va khong load -> Disabled;
#   con lai -> LoadableUnused (danh dau (loaded) neu dang nap)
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

# In bao cao: moi nhom 1 dong 'Ten (so luong): danh sach'.
# Script remediation doc dong 'LoadableUnused (...)' nay de biet can tat module nao.
mounted_line=$(tr '\n' ' ' <<< "$MOUNTED_FS" | sed 's/ *$//')
inuse_line=$(tr '\n' ' ' <<< "$FS_IN_USE" | sed 's/ *$//')

echo "MountedFSTypes: ${mounted_line:-none}"
echo "InUseModules: ${inuse_line:-none}"
echo "Kept (${#kept[@]}): ${kept[*]:-none}"
echo "Disabled (${#disabled[@]}): ${disabled[*]:-none}"
echo "Dedicated (${#dedicated[@]}): ${dedicated[*]:-none}"
echo "LoadableUnused (${#open[@]}): ${open[*]:-none}"

# Ket luan goi y: khong con module thua -> goi y PASS; con -> can nguoi xem xet.
# Van exit 0 vi day la rule Manual (nguoi danh gia quyet dinh cuoi cung).
if (( ${#open[@]} == 0 )); then
    echo "[MANUAL] AssessmentCandidate=PASS; 0 unused filesystem modules remain loadable (human confirmation required; read-only collector)"
else
    echo "[MANUAL] AssessmentCandidate=REVIEW_REQUIRED; ${#open[@]} unused filesystem modules are still loadable (read-only collector; no modules unloaded or modified)"
fi

exit 0
