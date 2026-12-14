#!/usr/bin/env bash

set -euo pipefail
export LC_ALL=C

if ! command -v systemctl >/dev/null 2>&1; then
    echo "ERROR: systemctl unavailable" >&2
    exit 2
fi

systemctl unmask systemd-journald.service

load_state="$(systemctl show systemd-journald.service \
    --property=LoadState --value 2>/dev/null || true)"
if [[ "$load_state" != "loaded" ]]; then
    echo "ERROR: systemd-journald.service failed to load (LoadState=${load_state:-unknown})" >&2
    exit 1
fi

systemctl start systemd-journald.service

active_state="$(systemctl show systemd-journald.service \
    --property=ActiveState --value 2>/dev/null || true)"
if [[ "$active_state" != "active" ]]; then
    echo "ERROR: systemd-journald.service failed to become active (ActiveState=${active_state:-unknown})" >&2
    exit 1
fi

echo "Service=$active_state"
