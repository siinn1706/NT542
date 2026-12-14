#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 6.1.2.2 - Dich vu rsyslog phai duoc enable va dang chay
# enabled: tu khoi dong cung he thong; active: dang chay luc kiem tra.
# Output 'Enabled=..., Active=...'; exit 0 = PASS, 1 = FAIL, 2 = ERROR
# =============================================================================

# Khong dung -e de tu xu ly loi
set -uo pipefail
export LC_ALL=C

# Khong co systemctl -> ERROR
if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl unavailable"
    exit 2
fi

# Doc LoadState va ActiveState cua rsyslog.service
load_state="$(systemctl show rsyslog.service \
    --property=LoadState --value 2>/dev/null)"
load_rc=$?

active="$(systemctl show rsyslog.service \
    --property=ActiveState --value 2>/dev/null)"
active_rc=$?

# Loi khi doc trang thai -> ERROR
if [[ "$load_rc" -ne 0 || "$active_rc" -ne 0 || -z "$active" ]]; then
    echo "Unable to determine rsyslog state"
    exit 2
fi

# Unit khong ton tai (chua cai rsyslog - xem 6.1.2.1) -> FAIL
if [[ "$load_state" == "not-found" ]]; then
    echo "Enabled=not-found, Active=$active"
    exit 1
fi

# is-enabled: enabled / disabled / masked / static...
enabled="$(systemctl is-enabled rsyslog.service 2>/dev/null || true)"
enabled="${enabled:-unknown}"

# Dat ca 3 dieu kien -> PASS
if [[ "$load_state" == "loaded" && "$enabled" == "enabled" && "$active" == "active" ]]; then
    echo "Enabled=enabled, Active=active"
    exit 0
fi

# Khong dat -> in trang thai thuc te (kem LoadState neu bat thuong) -> FAIL
if [[ -n "$load_state" && "$load_state" != "loaded" ]]; then
    echo "Enabled=$enabled, Active=$active, LoadState=$load_state"
else
    echo "Enabled=$enabled, Active=$active"
fi

exit 1
