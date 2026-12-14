#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 6.1.2.2 - Enable va start rsyslog
# Cac buoc: unmask -> kiem tra unit ton tai (phai cai rsyslog o 6.1.2.1 truoc) ->
# enable (tu chay khi boot) -> start -> verify enabled + active.
# exit 0 = thanh cong, 1 = khong dat sau khi sua, 2 = thieu systemctl
# =============================================================================

set -euo pipefail
export LC_ALL=C

if ! command -v systemctl >/dev/null 2>&1; then
    echo "ERROR: systemctl unavailable" >&2
    exit 2
fi

# Go mask neu dich vu bi chan
systemctl unmask rsyslog.service

# Unit phai nap duoc; not-found nghia la chua cai goi
load_state="$(systemctl show rsyslog.service \
    --property=LoadState --value 2>/dev/null || true)"
if [[ "$load_state" == "not-found" ]]; then
    echo "ERROR: rsyslog.service unit not found (ensure 6.1.2.1 installs rsyslog first)" >&2
    exit 1
elif [[ "$load_state" != "loaded" ]]; then
    echo "ERROR: rsyslog.service is not loaded (LoadState=${load_state:-unknown})" >&2
    exit 1
fi

# Bat tu khoi dong + khoi dong ngay
systemctl enable rsyslog.service
systemctl start rsyslog.service

# Verify lai trang thai sau khi sua
enabled="$(systemctl is-enabled rsyslog.service 2>/dev/null || true)"
active="$(systemctl show rsyslog.service \
    --property=ActiveState --value 2>/dev/null || true)"

if [[ "$enabled" != "enabled" || "$active" != "active" ]]; then
    echo "ERROR: rsyslog.service failed verification (Enabled=${enabled:-unknown}, Active=${active:-unknown})" >&2
    exit 1
fi

echo "Enabled=$enabled, Active=$active"
