#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 5.4.3.1 - /etc/shells khong duoc chua nologin
# exit 0 = khong co (PASS), 1 = co (FAIL, in so dong), 2 = loi doc file
# =============================================================================
# CIS 5.4.3.1 - Ensure nologin is not listed in /etc/shells (audit)

# Khong dung -e vi grep tra ve 1 khi khong khop (la ket qua binh thuong)
set -uo pipefail
export LC_ALL=C

# NOLOGIN_RE: dong (khong phai comment) co duong dan ket thuc bang /nologin,
# vd /usr/sbin/nologin, cho phep comment phia sau
shells_file="${CIS_SHELLS_FILE:-/etc/shells}"
NOLOGIN_RE='^[[:blank:]]*[^[:blank:]#]*/nologin([[:blank:]]*(#.*)?)?$'

# File phai ton tai, la file thuong va doc duoc
if [[ ! -e "$shells_file" ]]; then
    echo "File not found: $shells_file"
    exit 2
fi

if [[ ! -f "$shells_file" ]]; then
    echo "Not a regular file: $shells_file"
    exit 2
fi

if [[ ! -r "$shells_file" ]]; then
    echo "Unable to read $shells_file"
    exit 2
fi

rc=0
# grep: rc 0 = co dong khop, 1 = khong co, >1 = loi
matches=$(grep -En "$NOLOGIN_RE" "$shells_file") || rc=$?

case "$rc" in
    0)
        joined=$(printf '%s\n' "$matches" | paste -sd '; ' -)
        echo "nologin=present, Entries=$joined"
        exit 1
        ;;
    1)
        echo "nologin=absent"
        exit 0
        ;;
    *)
        echo "Unable to check $shells_file"
        exit 2
        ;;
esac
