#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 7.1.2 - Quyen file /etc/passwd-
# Yeu cau: owner root (UID 0), group root (GID 0), quyen 0644 hoac chat hon.
# Rieng 7.1.2: file backup /etc/passwd- KHONG ton tai cung duoc coi la DAT.
# exit 0 = PASS, 1 = FAIL, 2 = ERROR. In 1 dong 'Mode=.., UID=.., GID=..'
# =============================================================================
# CIS 7.1.2 - Ensure permissions on /etc/passwd- are configured (audit)

# Khong dung -e: script tu xu ly ma loi cua stat de tra ve exit 2
set -uo pipefail
export LC_ALL=C

# CIS_TARGET_FILE / CIS_EXPECT_UID / GID: chi de test (tests/account_test.sh)
# ghi de; chay that dung file he thong va root:root
target="${CIS_TARGET_FILE:-/etc/passwd-}"
expect_uid="${CIS_EXPECT_UID:-0}"
expect_gid="${CIS_EXPECT_GID:-0}"

stat_rc=0
# stat -L: theo symlink; in 'quyen uid gid loai_file' (vd: 644 0 0 regular file)
stat_out=$(stat -Lc '%a %u %g %F' -- "$target" 2>&1) || stat_rc=$?

# stat loi: phan biet symlink hong / file khong ton tai / loi khac -> ERROR
if [[ "$stat_rc" -ne 0 ]]; then
    if [[ "$stat_out" == *"No such file or directory"* && ! -L "$target" ]]; then
        parent_dir=$(dirname -- "$target")
        if [[ -d "$parent_dir" && -x "$parent_dir" ]]; then
            echo "Status=absent (compliant per CIS 7.1.2)"
            exit 0
        fi
        echo "Unable to stat $target: parent directory inaccessible"
        exit 2
    elif [[ -L "$target" ]]; then
        echo "Broken symlink: $target"
        exit 2
    else
        echo "Unable to stat $target: $stat_out"
        exit 2
    fi
fi

# Chi chap nhan file thuong (khong phai thu muc, socket...)
read -r mode uid gid ftype <<< "$stat_out"
if [[ "$ftype" != "regular file" && "$ftype" != "regular empty file" ]]; then
    echo "Not a regular file: $target ($ftype)"
    exit 2
fi

# Kiem tra du lieu stat dung dinh dang so
if ! [[ "$mode" =~ ^[0-7]{3,4}$ && "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]]; then
    echo "Unexpected stat output for $target: $stat_out"
    exit 2
fi

echo "Mode=$mode, UID=$uid, GID=$gid"

# Phep AND bit: (mode & 7133) == 0 nghia la KHONG co bit cam nao:
#   7000 = setuid/setgid/sticky, 0100 = owner execute,
#   0030 = group ghi+thuc thi, 0003 = other ghi+thuc thi
# -> con lai toi da rw-r--r-- (0644). Kem dieu kien owner/group dung.
# Forbidden bits: 07133 (special bits 7000 + u+x 0100 + g+wx 0030 + o+wx 0003)
if (( (8#$mode & 8#7133) == 0 )) && [[ "$uid" == "$expect_uid" && "$gid" == "$expect_gid" ]]; then
    exit 0
fi

exit 1
