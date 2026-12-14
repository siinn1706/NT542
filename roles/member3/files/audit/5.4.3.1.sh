#!/usr/bin/env bash
# CIS 5.4.3.1 - Ensure nologin is not listed in /etc/shells (audit)

set -uo pipefail
export LC_ALL=C

shells_file="${CIS_SHELLS_FILE:-/etc/shells}"
NOLOGIN_RE='^[[:blank:]]*[^[:blank:]#]*/nologin([[:blank:]]*(#.*)?)?$'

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
