# shellcheck shell=bash
# CIS 1.1.1.11 (L1, Manual) - Ensure unused filesystems kernel modules are not available
# File nay chua ham cham (audit) cua muc 1.1.1.11; playbooks/cis.sh nap tat ca file trong thu muc.

# Module giu lai vi he thong can (root ext4, /boot/efi vfat, overlay cho Docker, snap squashfs...).
FS_KEEP="ext4 jbd2 mbcache vfat fat msdos overlay squashfs isofs fuse autofs4 binfmt_misc efivarfs"

# Module da co muc CIS rieng, khong tinh lai o 1.1.1.11.
FS_OWN="cramfs freevxfs hfs hfsplus jffs2 udf usb_storage"

# In cac nhom module FS: Mounted, Kept, Disabled, LoadableUnused (dung chung cho audit va fix).
fs_module_groups() {
    local kdir mounted m
    kdir=$(readlink -e "/usr/lib/modules/$(uname -r)/kernel/fs" || readlink -e "/lib/modules/$(uname -r)/kernel/fs")
    mounted=$(findmnt -Dkerno fstype | sort -u)
    [[ -n $kdir ]] || return 0
    # Theo script CIS: moi file .ko trong kernel/fs/* (tru thu muc nls) la mot module.
    find "$kdir" -mindepth 2 -maxdepth 2 -type f -name '*.ko*' ! -path '*/nls/*' -printf '%f\n' |
        cut -d. -f1 | sort -u | while read -r m; do
            if grep -qw -- "$m" <<< "$mounted"; then echo "Mounted $m"
            elif [[ " $FS_KEEP " == *" $m "* || $m == mac_* ]]; then echo "Kept $m"
            elif [[ " $FS_OWN " == *" $m "* ]]; then continue
            elif mod_off "$m"; then echo "Disabled $m"
            else echo "LoadableUnused $m"
            fi
        done
}

# 1.1.1.11 (Manual): moi module FS khong dang mount, khong thuoc danh sach giu lai
# va khong co muc rieng deu phai blacklist + install /bin/false va khong dang nap.
audit_1_1_1_11() {
    local ev groups open
    ev=$(evfile 1.1.1.11)
    groups=$(fs_module_groups)
    {
        echo "# findmnt -Dkerno fstype"; findmnt -Dkerno fstype | sort -u
        for g in Mounted Kept Disabled LoadableUnused; do
            echo "$g: $(awk -v g="$g" '$1 == g {printf "%s ", $2}' <<< "$groups")"
        done
        echo "# lsmod"; lsmod
    } > "$ev"
    open=$(awk '$1 == "LoadableUnused" {printf "%s ", $2}' <<< "$groups")
    [[ -z $open ]] && { DETAIL="khong con module FS thua nap duoc"; return 0; }
    DETAIL="con nap duoc: ${open% }"; return 1
}
