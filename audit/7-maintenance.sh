# shellcheck shell=bash
# Chuong 7 - System Maintenance.

# 7.1.1, 7.1.3: /etc/passwd, /etc/group la 0644 hoac chat hon, chu root:root.
audit_7_1_1() { perm_ok /etc/passwd 644; }
audit_7_1_3() { perm_ok /etc/group 644; }

# 7.1.2: /etc/passwd- (ban sao luu) la 0644 hoac chat hon, root:root. Khong co file thi dat.
audit_7_1_2() {
    [[ -e /etc/passwd- ]] || { DETAIL="/etc/passwd- khong ton tai"; return 0; }
    perm_ok /etc/passwd- 644
}

# Liet ke file SUID/SGID theo script CIS: tren cac mount tru nfs/proc/smb/vfat/iso9660/
# efivarfs/selinuxfs, /run/user, mount noexec hoac nosuid. In "path,mode,owner,package,status":
#   PKG       thuoc goi va dpkg --verify khong bao file bi sua
#   MODIFIED  thuoc goi nhung noi dung/quyen khac ban goi
#   CONTAINER nam trong lop image Docker (/var/lib/docker), do image cung cap
#   SNAP      nam trong snap (squashfs chi doc, snapd kiem chu ky khi cai)
#   UNOWNED   khong thuoc goi nao
suid_table() {
    local mnt f pkg st
    findmnt -Dkerno fstype,target,options |
        awk '$1 !~ /^(nfs|proc|smb|vfat|iso9660|efivarfs|selinuxfs)/ && $2 !~ /^\/run\/user\// && $3 !~ /noexec/ && $3 !~ /nosuid/ {print $2}' |
        while read -r mnt; do
            find "$mnt" -xdev -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null
        done | sort -u | while read -r f; do
            pkg="" st=""
            if [[ $f == /var/lib/docker/* ]]; then st=CONTAINER
            elif [[ $f =~ ^/snap/([^/]+)/ ]] && [[ $(findmnt -no FSTYPE -T "$f") == squashfs ]]; then
                pkg="snap:${BASH_REMATCH[1]}" st=SNAP
            else
                pkg=$(dpkg -S "$f" 2>/dev/null || dpkg -S "${f#/usr}" 2>/dev/null)
                pkg=${pkg%%: *}
            fi
            if [[ -n $st ]]; then :
            elif [[ -z $pkg ]]; then st=UNOWNED
            elif dpkg --verify "$pkg" 2>/dev/null | awk -v a="$f" -v b="${f#/usr}" '$NF == a || $NF == b {x = 1} END {exit !x}'; then st=MODIFIED
            else st=PKG
            fi
            echo "$f,$(stat -c '%a,%U' "$f"),${pkg:--},$st"
        done
}

# 7.1.13 (Manual): CIS yeu cau ra soat danh sach SUID/SGID, khong co chuong trinh la.
# Tu cham: PASS khi khong co file UNOWNED hoac MODIFIED. Bang chung la bang day du.
audit_7_1_13() {
    local ev table bad
    ev=$(evfile 7.1.13)
    table=$(suid_table)
    { echo "path,mode,owner,package,status"; echo "$table"; } > "$ev"
    bad=$(grep -E ',(UNOWNED|MODIFIED)$' <<< "$table")
    [[ -z $bad ]] && { DETAIL="$(grep -c . <<< "$table") file, deu thuoc goi/snap/image"; return 0; }
    DETAIL="can xem: $(cut -d, -f1,5 <<< "$bad" | head -n3 | paste -sd' ')"; return 1
}
