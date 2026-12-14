#!/usr/bin/env bash
# CIS 1.1.1.11 - Disable filesystem kernel modules that the read-only collector
# reports as unused and not loaded. Loaded or in-use modules are never touched.

set -euo pipefail
export LC_ALL=C

l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"
DRY_RUN="${DRY_RUN:-0}"
COLLECTOR="${CIS_1_1_1_11_COLLECTOR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../audit/1.1.1.11.sh}"
CONFIG_FILE="${l_root}/etc/modprobe.d/60-cis-unused-fs.conf"
BACKUP_BASE="${l_root}/var/backups"

die() {
    echo "ERROR: $*" >&2
    exit 2
}

if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    die "Root privileges required"
fi
[[ -r "$COLLECTOR" ]] || die "Collector not found: $COLLECTOR"

collect() {
    local out
    out="$(bash "$COLLECTOR")" || die "Collector failed"
    if grep -q '^\[MANUAL/N/A\]' <<< "$out"; then
        echo "N/A"
        return 0
    fi
    grep -m1 '^LoadableUnused (' <<< "$out" | sed 's/^LoadableUnused ([0-9]*): //' || die "Collector output has no LoadableUnused line"
}

l_unused="$(collect)"
if [[ "$l_unused" == "N/A" ]]; then
    echo "1.1.1.11: no filesystem module directory; nothing to disable"
    exit 0
fi

a_disable=()
a_loaded=()
for l_entry in $l_unused; do
    [[ "$l_entry" == "none" ]] && continue
    if [[ "$l_entry" == *"(loaded)" ]]; then
        a_loaded+=("${l_entry%(loaded)}")
        continue
    fi
    [[ "$l_entry" =~ ^[a-z0-9_]+$ ]] || die "Unexpected module name: $l_entry"
    a_disable+=("$l_entry")
done

if (( ${#a_disable[@]} == 0 && ${#a_loaded[@]} == 0 )); then
    echo "1.1.1.11: already compliant (0 unused filesystem modules loadable)"
    exit 0
fi

tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT
{
    echo "# CIS 1.1.1.11 - unused filesystem kernel modules (managed by NT542 CIS remediation)"
    {
        if [[ -f "$CONFIG_FILE" ]]; then
            awk '$1 == "install" && $3 ~ /^(\/usr)?\/bin\/false$/ {print $2}' "$CONFIG_FILE"
        fi
        printf '%s\n' "${a_disable[@]+"${a_disable[@]}"}"
    } | awk 'NF' | sort -u | while IFS= read -r l_mod; do
        printf 'install %s /bin/false\nblacklist %s\n' "$l_mod" "$l_mod"
    done
} > "$tmp_file"

if [[ "$DRY_RUN" == "1" ]]; then
    echo "DRY_RUN: would disable ${#a_disable[@]} module(s) in $CONFIG_FILE: ${a_disable[*]:-none}"
    if (( ${#a_loaded[@]} > 0 )); then
        echo "DRY_RUN: loaded module(s) need manual unload first: ${a_loaded[*]}"
    fi
    exit 0
fi

BACKUP_DIR=""
if (( ${#a_disable[@]} > 0 )); then
    mkdir -p "$BACKUP_BASE" "$(dirname "$CONFIG_FILE")"
    BACKUP_DIR="$(mktemp -d "${BACKUP_BASE}/cis-1.1.1.11.XXXXXXXX")"
    chmod 700 "$BACKUP_DIR"
    if [[ -f "$CONFIG_FILE" ]]; then
        cp -a "$CONFIG_FILE" "$BACKUP_DIR/"
    else
        : > "$BACKUP_DIR/.absent"
    fi
    install -m 0644 "$tmp_file" "$CONFIG_FILE"
    echo "Backup saved to $BACKUP_DIR"
    echo "Disabled ${#a_disable[@]} module(s) in $CONFIG_FILE: ${a_disable[*]}"
fi

restore() {
    [[ -n "$BACKUP_DIR" ]] || return 0
    if [[ -f "$BACKUP_DIR/.absent" ]]; then
        rm -f "$CONFIG_FILE"
    else
        cp -a "$BACKUP_DIR/$(basename "$CONFIG_FILE")" "$CONFIG_FILE"
    fi
    echo "Restored $CONFIG_FILE from $BACKUP_DIR" >&2
}

l_after="$(collect)"
a_left=()
for l_entry in $l_after; do
    [[ "$l_entry" == "none" ]] || a_left+=("$l_entry")
done

if (( ${#a_left[@]} > 0 )); then
    for l_entry in "${a_left[@]}"; do
        if [[ "$l_entry" != *"(loaded)" ]]; then
            restore
            echo "ERROR: Verification failed; still loadable: ${a_left[*]}" >&2
            exit 2
        fi
    done
    echo "FAIL: loaded module(s) need manual unload before they can be disabled: ${a_left[*]}"
    exit 1
fi

echo "1.1.1.11: 0 unused filesystem modules remain loadable"
exit 0
