#!/usr/bin/env bash

set -uo pipefail
export LC_ALL=C

package="rsyslog-gnutls"

if ! command -v dpkg-query >/dev/null 2>&1; then
    echo "dpkg-query unavailable"
    exit 2
fi

status="$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null)"
rc=$?

if [[ "$rc" -eq 0 ]]; then
    if [[ "$status" == "install ok installed" ]]; then
        echo "Package=$package, Installed=True"
        exit 0
    fi
    echo "Package=$package, Installed=False, Status=${status:-unknown}"
    exit 1
elif [[ "$rc" -eq 1 ]]; then
    err_msg="$(dpkg-query -W -f='${Status}' "$package" 2>&1 >/dev/null || true)"
    if [[ -z "$err_msg" || "$err_msg" == *"no packages found"* ]]; then
        echo "Package=$package, Installed=False"
        exit 1
    fi
    echo "Unable to check package=$package ($err_msg)"
    exit 2
fi

echo "Unable to check package=$package (rc=$rc)"
exit 2
