#!/usr/bin/env bash

set -euo pipefail

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

l_root="${CIS_TEST_ROOT:-}"

if [[ -n "$l_root" ]]; then
    l_root="${l_root%/}"
    if [[ -z "$l_root" || ! -d "$l_root" ]]; then
        echo "ERROR: Invalid CIS_TEST_ROOT" >&2
        exit 2
    fi
elif [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

if ! command -v ufw >/dev/null 2>&1; then
    echo "ERROR: UFW is not installed" >&2
    exit 2
fi

if ! l_status="$(ufw status verbose 2>/dev/null)"; then
    echo "ERROR: Cannot read UFW status" >&2
    exit 2
fi

if grep -Eq '^Status:[[:space:]]+inactive([[:space:]]|$)' <<< "$l_status"; then
    echo "inactive"
    exit 1
fi

if ! grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<< "$l_status"; then
    echo "ERROR: Unknown UFW status" >&2
    exit 2
fi

l_policy="$(
    awk '
        /^Default:/ {
            line = $0
            sub(/^Default:[[:space:]]*/, "", line)
            n = split(line, parts, ",")
            for (i = 1; i <= n; i++) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
                if (parts[i] ~ /\(outgoing\)$/) {
                    print parts[i]
                    exit
                }
            }
        }
    ' <<< "$l_status"
)"

case "$l_policy" in
    "deny (outgoing)"|"reject (outgoing)")
        echo "$l_policy"
        exit 0
        ;;
    "allow (outgoing)")
        echo "$l_policy"
        exit 1
        ;;
    *)
        echo "ERROR: Unknown outgoing policy: ${l_policy:-N/A}" >&2
        exit 2
        ;;
esac
