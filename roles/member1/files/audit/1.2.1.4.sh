#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 1.2.1.4 - Ensure access to /etc/apt/trusted.gpg.d is configured
# Thu muc chua khoa GPG ma APT tin tuong de xac minh goi phan mem.
# Script chi IN thong tin stat (quyen, UID, GID) cua thu muc; viec so sanh
# voi yeu cau CIS (root:root, 0755 tro xuong) do 1.2.1.4_check.yml thuc hien.
# exit 0 = doc duoc, exit 2 = loi (khong ton tai / khong phai thu muc)
# =============================================================================

# Che do an toan cua bash + LC_ALL=C de output stat on dinh
set -euo pipefail
export LC_ALL=C

# CIS_TEST_ROOT chi dung cho unit test; chay that thi rong -> /etc/apt/trusted.gpg.d
l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"
TARGET_DIR="${l_root}/etc/apt/trusted.gpg.d"

# Thu muc khong ton tai hoac khong phai thu muc -> ERROR (exit 2)
if [[ ! -e "$TARGET_DIR" ]]; then
    echo "ERROR: Target directory $TARGET_DIR does not exist" >&2
    exit 2
fi

if [[ ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: Target path $TARGET_DIR is not a directory" >&2
    exit 2
fi

# In theo dinh dang giong lenh stat goc:
#   Access: (0755/drwxr-xr-x) Uid: ( 0/ root) Gid: ( 0/ root)
# -L: theo symlink de lay thong tin thu muc that
# File _check.yml dung regex lay Access (quyen), Uid, Gid tu dong nay
stat -Lc 'Access: (%04a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' "$TARGET_DIR"
