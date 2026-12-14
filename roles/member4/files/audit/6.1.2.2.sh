#!/usr/bin/env bash

set -uo pipefail
export LC_ALL=C

if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl unavailable"
    exit 2
fi

load_state="$(systemctl show rsyslog.service \
    --property=LoadState --value 2>/dev/null)"
load_rc=$?

active="$(systemctl show rsyslog.service \
    --property=ActiveState --value 2>/dev/null)"
active_rc=$?

if [[ "$load_rc" -ne 0 || "$active_rc" -ne 0 || -z "$active" ]]; then
    echo "Unable to determine rsyslog state"
    exit 2
fi

if [[ "$load_state" == "not-found" ]]; then
    echo "Enabled=not-found, Active=$active"
    exit 1
fi

enabled="$(systemctl is-enabled rsyslog.service 2>/dev/null || true)"
enabled="${enabled:-unknown}"

if [[ "$load_state" == "loaded" && "$enabled" == "enabled" && "$active" == "active" ]]; then
    echo "Enabled=enabled, Active=active"
    exit 0
fi

if [[ -n "$load_state" && "$load_state" != "loaded" ]]; then
    echo "Enabled=$enabled, Active=$active, LoadState=$load_state"
else
    echo "Enabled=$enabled, Active=$active"
fi

exit 1
