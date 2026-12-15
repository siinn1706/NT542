# shellcheck shell=bash
# Chuong 1 - Initial Setup. Moi ham chi doc, dat DETAIL, tra 0 PASS / 1 FAIL / khac ERROR.

# 1.1.1.1-3: module cramfs/freevxfs/hfs khong co trong kernel (hoac builtin),
# hoac khong nap + "blacklist" + "install ... /bin/false|true" trong modprobe --showconfig.
audit_1_1_1_1() { mod_off cramfs; }
audit_1_1_1_2() { mod_off freevxfs; }
audit_1_1_1_3() { mod_off hfs; }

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

# 1.2.1.4: /etc/apt/trusted.gpg.d thuoc root:root, quyen 0755 hoac chat hon.
audit_1_2_1_4() { perm_ok /etc/apt/trusted.gpg.d 755; }

# 1.2.2.1 (Manual): theo CIS chay apt update roi apt -s upgrade, khong con goi nang cap,
# khong can reboot. Them: khong co goi bi hold, co du apparmor/auditd/ufw.
audit_1_2_2_1() {
    local ev up holds miss="" p note=""
    ev=$(evfile 1.2.2.1)
    apt-get update -qq >/dev/null 2>&1 || note="apt update loi; "
    up=$(apt-get -s upgrade 2>/dev/null | awk '/^[0-9]+ upgraded/ {print $1}')
    holds=$(apt-mark showhold)
    for p in apparmor auditd ufw; do pkg_ok "$p" || miss+="$p "; done
    DETAIL=$note
    {
        echo "# apt lists: $(ls -t --time-style=+%F_%T -l /var/lib/apt/lists/*Release 2>/dev/null | head -n1 | awk '{print $6}')"
        echo "# apt-get -s upgrade"; apt-get -s upgrade 2>&1 | grep -E '^(Inst|[0-9]+ upgraded)'
        echo "# apt-mark showhold"; echo "$holds"
        echo "# reboot-required"; cat /var/run/reboot-required 2>/dev/null
        echo "# thieu: $miss"
    } > "$ev"
    [[ ${up:-x} == 0 ]] || { DETAIL+="con ${up:-?} goi can nang cap"; return 1; }
    [[ -z $holds ]] || { DETAIL+="goi bi hold: $(paste -sd' ' <<< "$holds")"; return 1; }
    [[ -z $miss ]] || { DETAIL+="chua cai: $miss"; return 1; }
    [[ ! -f /var/run/reboot-required ]] || { DETAIL+="can reboot de nap ban cap nhat"; return 1; }
    DETAIL+="da cap nhat het, khong can reboot"; return 0
}

# 1.5.2: fs.protected_symlinks = 1 khi chay va trong file sysctl co hieu luc.
audit_1_5_2() { sysctl_ok fs.protected_symlinks 1; }
