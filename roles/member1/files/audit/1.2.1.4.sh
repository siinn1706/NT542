#!/usr/bin/env bash

set -euo pipefail
export LC_ALL=C

l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"
TARGET_DIR="${l_root}/etc/apt/trusted.gpg.d"

if [[ ! -e "$TARGET_DIR" ]]; then
    echo "ERROR: Target directory $TARGET_DIR does not exist" >&2
    exit 2
fi

if [[ ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: Target path $TARGET_DIR is not a directory" >&2
    exit 2
fi

stat -Lc 'Access: (%04a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' "$TARGET_DIR"
