#!/usr/bin/env bash

set -uo pipefail
export LC_ALL=C

if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl unavailable"
    exit 2
fi

load_state="$(systemctl show systemd-journald.service \
    --property=LoadState --value 2>/dev/null)"
load_rc=$?

active_state="$(systemctl show systemd-journald.service \
    --property=ActiveState --value 2>/dev/null)"
active_rc=$?

if [[ "$load_rc" -ne 0 || "$active_rc" -ne 0 || -z "$active_state" ]]; then
    echo "Unable to determine journald state"
    exit 2
fi

if [[ "$load_state" == "loaded" && "$active_state" == "active" ]]; then
    echo "Service=active"
    exit 0
fi

if [[ -n "$load_state" && "$load_state" != "loaded" ]]; then
    echo "Service=$active_state, LoadState=$load_state"
else
    echo "Service=$active_state"
fi

exit 1
