#!/usr/bin/env bash
# CIS 7.1.2 - Ensure permissions on /etc/passwd- are configured (audit)

set -uo pipefail
export LC_ALL=C

target="${CIS_TARGET_FILE:-/etc/passwd-}"
expect_uid="${CIS_EXPECT_UID:-0}"
expect_gid="${CIS_EXPECT_GID:-0}"

stat_rc=0
stat_out=$(stat -Lc '%a %u %g %F' -- "$target" 2>&1) || stat_rc=$?

if [[ "$stat_rc" -ne 0 ]]; then
    if [[ "$stat_out" == *"No such file or directory"* && ! -L "$target" ]]; then
        parent_dir=$(dirname -- "$target")
        if [[ -d "$parent_dir" && -x "$parent_dir" ]]; then
            echo "Status=absent (compliant per CIS 7.1.2)"
            exit 0
        fi
        echo "Unable to stat $target: parent directory inaccessible"
        exit 2
    elif [[ -L "$target" ]]; then
        echo "Broken symlink: $target"
        exit 2
    else
        echo "Unable to stat $target: $stat_out"
        exit 2
    fi
fi

read -r mode uid gid ftype <<< "$stat_out"
if [[ "$ftype" != "regular file" && "$ftype" != "regular empty file" ]]; then
    echo "Not a regular file: $target ($ftype)"
    exit 2
fi

if ! [[ "$mode" =~ ^[0-7]{3,4}$ && "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]]; then
    echo "Unexpected stat output for $target: $stat_out"
    exit 2
fi

echo "Mode=$mode, UID=$uid, GID=$gid"

# Forbidden bits: 07133 (special bits 7000 + u+x 0100 + g+wx 0030 + o+wx 0003)
if (( (8#$mode & 8#7133) == 0 )) && [[ "$uid" == "$expect_uid" && "$gid" == "$expect_gid" ]]; then
    exit 0
fi

exit 1
