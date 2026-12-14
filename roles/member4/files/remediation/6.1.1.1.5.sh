#!/usr/bin/env bash
# CIS 6.1.1.1.5 - Configure journald log rotation and retention limits through a
# drop-in, then verify the effective (last-wins) values.

set -euo pipefail
export LC_ALL=C

l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"
DRY_RUN="${DRY_RUN:-0}"
CONF_DIR="${l_root}/etc/systemd/journald.conf.d"
CONFIG_FILE="${CONF_DIR}/60-cis-rotation.conf"
BACKUP_BASE="${l_root}/var/backups"

declare -A DESIRED=(
    [SystemMaxUse]="${CIS_JOURNAL_SYSTEM_MAX_USE:-1G}"
    [SystemKeepFree]="${CIS_JOURNAL_SYSTEM_KEEP_FREE:-2G}"
    [RuntimeMaxUse]="${CIS_JOURNAL_RUNTIME_MAX_USE:-200M}"
    [RuntimeKeepFree]="${CIS_JOURNAL_RUNTIME_KEEP_FREE:-500M}"
    [MaxFileSec]="${CIS_JOURNAL_MAX_FILE_SEC:-1month}"
)
KEYS=(SystemMaxUse SystemKeepFree RuntimeMaxUse RuntimeKeepFree MaxFileSec)

die() {
    echo "ERROR: $*" >&2
    exit 2
}

if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    die "Root privileges required"
fi

for l_key in "${KEYS[@]}"; do
    [[ "${DESIRED[$l_key]}" =~ ^[0-9]+[A-Za-z]*$ ]] || die "Invalid value for $l_key: ${DESIRED[$l_key]}"
done

effective_config() {
    if [[ -z "$l_root" ]]; then
        systemd-analyze cat-config systemd/journald.conf 2>/dev/null || die "Cannot read journald configuration"
        return 0
    fi
    local l_dir l_file
    [[ -f "${l_root}/etc/systemd/journald.conf" ]] && cat "${l_root}/etc/systemd/journald.conf"
    for l_file in $(
        for l_dir in /usr/lib/systemd/journald.conf.d /run/systemd/journald.conf.d /etc/systemd/journald.conf.d; do
            [[ -d "${l_root}${l_dir}" ]] && find "${l_root}${l_dir}" -maxdepth 1 -type f -name '*.conf' -printf '%f\n'
        done | sort -u
    ); do
        for l_dir in /etc/systemd/journald.conf.d /run/systemd/journald.conf.d /usr/lib/systemd/journald.conf.d; do
            if [[ -f "${l_root}${l_dir}/${l_file}" ]]; then
                cat "${l_root}${l_dir}/${l_file}"
                break
            fi
        done
    done
}

effective_value() {
    awk -F= -v key="$1" '
        /^[[:space:]]*[#;]/ { next }
        { k = $1; gsub(/[[:space:]]/, "", k) }
        k == key { v = substr($0, index($0, "=") + 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); val = v }
        END { print val }
    ' <<< "$2"
}

check_compliant() {
    local l_cfg l_key l_val l_bad=()
    l_cfg="$(effective_config)"
    for l_key in "${KEYS[@]}"; do
        l_val="$(effective_value "$l_key" "$l_cfg")"
        [[ "$l_val" == "${DESIRED[$l_key]}" ]] || l_bad+=("${l_key}=${l_val:-unset}")
    done
    if (( ${#l_bad[@]} > 0 )); then
        echo "${l_bad[*]}"
        return 1
    fi
}

if l_before="$(check_compliant)"; then
    echo "6.1.1.1.5: already compliant"
    exit 0
fi

tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT
{
    echo "# CIS 6.1.1.1.5 - journald rotation and retention (managed by NT542 CIS remediation)"
    echo "[Journal]"
    for l_key in "${KEYS[@]}"; do
        echo "${l_key}=${DESIRED[$l_key]}"
    done
} > "$tmp_file"

if [[ "$DRY_RUN" == "1" ]]; then
    echo "DRY_RUN: would write $CONFIG_FILE (current: $l_before)"
    exit 0
fi

mkdir -p "$BACKUP_BASE" "$CONF_DIR"
BACKUP_DIR="$(mktemp -d "${BACKUP_BASE}/cis-6.1.1.1.5.XXXXXXXX")"
chmod 700 "$BACKUP_DIR"
if [[ -f "$CONFIG_FILE" ]]; then
    cp -a "$CONFIG_FILE" "$BACKUP_DIR/"
else
    : > "$BACKUP_DIR/.absent"
fi
install -m 0644 "$tmp_file" "$CONFIG_FILE"
echo "Backup saved to $BACKUP_DIR"

restore() {
    if [[ -f "$BACKUP_DIR/.absent" ]]; then
        rm -f "$CONFIG_FILE"
    else
        cp -a "$BACKUP_DIR/$(basename "$CONFIG_FILE")" "$CONFIG_FILE"
    fi
    if [[ -z "$l_root" ]]; then
        systemctl restart systemd-journald || true
    fi
    echo "Restored $CONFIG_FILE from $BACKUP_DIR" >&2
}

if [[ -z "$l_root" ]]; then
    if ! systemctl restart systemd-journald || ! systemctl is-active --quiet systemd-journald; then
        restore
        die "systemd-journald failed to restart with the new configuration"
    fi
fi

if ! l_after="$(check_compliant)"; then
    restore
    die "Effective journald configuration still differs (overridden by a later drop-in?): $l_after"
fi

echo "6.1.1.1.5: configured ${KEYS[*]} in $CONFIG_FILE"
exit 0
