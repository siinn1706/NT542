#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 6.1.1.1.1 - Dich vu systemd-journald phai dang chay
# journald la noi thu thap log trung tam cua systemd (kernel, dich vu, dang nhap...).
# Neu journald tat/bi mask -> mat log -> khong dieu tra su co duoc.
# Dieu kien PASS: LoadState=loaded (unit nap duoc, khong bi mask) va ActiveState=active.
# Output 'Service=<trang thai>'; exit 0 = PASS, 1 = FAIL, 2 = ERROR
# =============================================================================

# Khong dung -e de tu bat ma loi cua systemctl va tra ve exit 2
set -uo pipefail
export LC_ALL=C

# Khong co systemctl (vd container) -> khong kiem tra duoc -> ERROR
if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl unavailable"
    exit 2
fi

# Doc 2 thuoc tinh cua unit: LoadState (loaded / masked / not-found)
# va ActiveState (active / inactive / failed). Luu ma thoat de phat hien loi.
load_state="$(systemctl show systemd-journald.service \
    --property=LoadState --value 2>/dev/null)"
load_rc=$?

active_state="$(systemctl show systemd-journald.service \
    --property=ActiveState --value 2>/dev/null)"
active_rc=$?

# systemctl loi hoac khong tra ve trang thai -> ERROR
if [[ "$load_rc" -ne 0 || "$active_rc" -ne 0 || -z "$active_state" ]]; then
    echo "Unable to determine journald state"
    exit 2
fi

# Dat yeu cau -> PASS
if [[ "$load_state" == "loaded" && "$active_state" == "active" ]]; then
    echo "Service=active"
    exit 0
fi

# Khong dat: in them LoadState neu bat thuong (vd masked) de de chan doan -> FAIL
if [[ -n "$load_state" && "$load_state" != "loaded" ]]; then
    echo "Service=$active_state, LoadState=$load_state"
else
    echo "Service=$active_state"
fi

exit 1
