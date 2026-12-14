#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 6.1.1.1.1 - Bat lai dich vu systemd-journald
# Cac buoc: unmask (go chan) -> kiem tra unit nap duoc -> start -> verify active.
# Khong can 'enable' vi journald la dich vu static, luon duoc systemd kich hoat qua socket.
# exit 0 = thanh cong, 1 = sua xong ma van khong dat, 2 = loi moi truong
# =============================================================================

# -e: bat ky lenh systemctl nao loi thi dung ngay
set -euo pipefail
export LC_ALL=C

if ! command -v systemctl >/dev/null 2>&1; then
    echo "ERROR: systemctl unavailable" >&2
    exit 2
fi

# Go mask (neu ai do da 'systemctl mask' de vo hieu hoa han dich vu)
systemctl unmask systemd-journald.service

# Kiem tra unit da nap duoc sau khi unmask
load_state="$(systemctl show systemd-journald.service \
    --property=LoadState --value 2>/dev/null || true)"
if [[ "$load_state" != "loaded" ]]; then
    echo "ERROR: systemd-journald.service failed to load (LoadState=${load_state:-unknown})" >&2
    exit 1
fi

# Khoi dong dich vu roi xac minh ActiveState=active
systemctl start systemd-journald.service

active_state="$(systemctl show systemd-journald.service \
    --property=ActiveState --value 2>/dev/null || true)"
if [[ "$active_state" != "active" ]]; then
    echo "ERROR: systemd-journald.service failed to become active (ActiveState=${active_state:-unknown})" >&2
    exit 1
fi

echo "Service=$active_state"
