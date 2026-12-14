#!/usr/bin/env bash

set -euo pipefail
export LC_ALL=C

l_rule_id="1.2.1.4"
l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"

if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

TARGET_DIR="${l_root}/etc/apt/trusted.gpg.d"
BACKUP_BASE="${l_root}/var/backups"

if [[ -L "$TARGET_DIR" ]]; then
    echo "ERROR: Target path $TARGET_DIR is a symbolic link" >&2
    exit 2
fi

if [[ ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: Target directory $TARGET_DIR does not exist" >&2
    exit 2
fi

l_before_stat="$(stat -Lc 'Access: (%04a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' "$TARGET_DIR")"
read -r l_mode l_uid l_gid <<< "$(stat -Lc '%04a %u %g' "$TARGET_DIR")"

l_mode_ok="false"
l_owner_ok="false"
if [[ "$l_mode" =~ ^0[0-7][0145][0145]$ ]]; then
    l_mode_ok="true"
fi
if [[ "$l_uid" == "0" && "$l_gid" == "0" ]]; then
    l_owner_ok="true"
fi

if [[ "$l_mode_ok" == "true" && "$l_owner_ok" == "true" ]]; then
    echo "CHANGED=false"
    echo "Directory $TARGET_DIR already compliant (${l_before_stat})"
    exit 0
fi

mkdir -p "$BACKUP_BASE"
BACKUP_DIR="$(mktemp -d "${BACKUP_BASE}/cis-${l_rule_id}.XXXXXXXX")"
printf '%s\n' "$l_before_stat" > "${BACKUP_DIR}/metadata-before.txt"

if [[ "$l_owner_ok" != "true" ]]; then
    chown root:root "$TARGET_DIR"
fi

if [[ "$l_mode_ok" != "true" ]]; then
    chmod u-s,g-s,o-t,go-w "$TARGET_DIR"
fi

read -r l_after_mode l_after_uid l_after_gid <<< "$(stat -Lc '%04a %u %g' "$TARGET_DIR")"
if [[ "$l_after_uid" != "0" || "$l_after_gid" != "0" ]] || [[ ! "$l_after_mode" =~ ^0[0-7][0145][0145]$ ]]; then
    echo "ERROR: Post-remediation verification failed on $TARGET_DIR (mode=${l_after_mode}, uid=${l_after_uid}, gid=${l_after_gid})" >&2
    exit 2
fi

echo "BACKUP_DIR=${BACKUP_DIR}"
echo "CHANGED=true"
echo "Configured permissions on $TARGET_DIR (mode=${l_after_mode}, uid=${l_after_uid}, gid=${l_after_gid})"
