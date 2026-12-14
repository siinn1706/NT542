#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 6.1.1.1.5 - Cau hinh xoay vong / gioi han dung luong log journald
# Muc tieu: log khong lam day dia nhung van giu du lau de dieu tra. Ghi drop-in
# /etc/systemd/journald.conf.d/60-cis-rotation.conf voi:
#   SystemMaxUse    : dung luong toi da log tren dia (mac dinh 1G)
#   SystemKeepFree  : luon chua lai bao nhieu dung luong trong (2G)
#   RuntimeMaxUse   : dung luong toi da log trong RAM /run (200M)
#   RuntimeKeepFree : chua trong RAM (500M)
#   MaxFileSec      : moi file journal toi da bao lau thi xoay sang file moi (1month)
# Co the doi gia tri qua bien moi truong CIS_JOURNAL_*.
# Dung drop-in thay vi sua journald.conf goc: khong dung file cua goi, de go bo.
# An toan: backup -> ghi -> restart journald -> verify gia tri HIEU LUC (file sau
# ghi de file truoc) -> loi thi khoi phuc. exit 0 = OK, 2 = loi
# =============================================================================
# CIS 6.1.1.1.5 - Configure journald log rotation and retention limits through a
# drop-in, then verify the effective (last-wins) values.

set -euo pipefail
export LC_ALL=C

# CIS_TEST_ROOT: thu muc goc gia lap cho test; DRY_RUN=1: chi in ke hoach
l_root="${CIS_TEST_ROOT:-}"
l_root="${l_root%/}"
DRY_RUN="${DRY_RUN:-0}"
CONF_DIR="${l_root}/etc/systemd/journald.conf.d"
CONFIG_FILE="${CONF_DIR}/60-cis-rotation.conf"
BACKUP_BASE="${l_root}/var/backups"

# Bang gia tri mong muon cho tung khoa (mang ket hop key -> value)
declare -A DESIRED=(
    [SystemMaxUse]="${CIS_JOURNAL_SYSTEM_MAX_USE:-1G}"
    [SystemKeepFree]="${CIS_JOURNAL_SYSTEM_KEEP_FREE:-2G}"
    [RuntimeMaxUse]="${CIS_JOURNAL_RUNTIME_MAX_USE:-200M}"
    [RuntimeKeepFree]="${CIS_JOURNAL_RUNTIME_KEEP_FREE:-500M}"
    [MaxFileSec]="${CIS_JOURNAL_MAX_FILE_SEC:-1month}"
)
KEYS=(SystemMaxUse SystemKeepFree RuntimeMaxUse RuntimeKeepFree MaxFileSec)

# die: in loi va thoat ma 2
die() {
    echo "ERROR: $*" >&2
    exit 2
}

# Chay that bat buoc root
if [[ -z "$l_root" && "$EUID" -ne 0 ]]; then
    die "Root privileges required"
fi

# Kiem tra gia tri hop le dang <so><don vi> (vd 1G, 200M, 1month)
for l_key in "${KEYS[@]}"; do
    [[ "${DESIRED[$l_key]}" =~ ^[0-9]+[A-Za-z]*$ ]] || die "Invalid value for $l_key: ${DESIRED[$l_key]}"
done

# effective_config: lay toan bo cau hinh journald theo DUNG thu tu systemd doc:
#   journald.conf goc roi cac drop-in *.conf sap xep theo ten.
# Chay that: dung 'systemd-analyze cat-config'. Khi test: tu mo phong (file cung ten
# o /etc uu tien hon /run, hon /usr/lib).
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

# effective_value: tim gia tri CUOI CUNG cua 1 khoa (quy tac last-wins), bo dong comment # ;
effective_value() {
    awk -F= -v key="$1" '
        /^[[:space:]]*[#;]/ { next }
        { k = $1; gsub(/[[:space:]]/, "", k) }
        k == key { v = substr($0, index($0, "=") + 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); val = v }
        END { print val }
    ' <<< "$2"
}

# check_compliant: so tung khoa voi gia tri mong muon; in danh sach khoa sai, return 1 neu co sai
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

# Da dat thi khong lam gi (idempotent)
if l_before="$(check_compliant)"; then
    echo "6.1.1.1.5: already compliant"
    exit 0
fi

# Soan noi dung drop-in trong file tam: section [Journal] + 5 khoa
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT
{
    echo "# CIS 6.1.1.1.5 - journald rotation and retention (managed by NT542 CIS remediation)"
    echo "[Journal]"
    for l_key in "${KEYS[@]}"; do
        echo "${l_key}=${DESIRED[$l_key]}"
    done
} > "$tmp_file"

# Chay thu: chi in ra se ghi file nao va gia tri hien tai dang sai
if [[ "$DRY_RUN" == "1" ]]; then
    echo "DRY_RUN: would write $CONFIG_FILE (current: $l_before)"
    exit 0
fi

# Backup drop-in cu (hoac danh dau .absent neu chua co), roi cai file moi quyen 0644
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

# restore: khoi phuc cau hinh cu va restart journald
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

# Ap dung: restart journald; khong len duoc -> khoi phuc va bao loi
if [[ -z "$l_root" ]]; then
    if ! systemctl restart systemd-journald || ! systemctl is-active --quiet systemd-journald; then
        restore
        die "systemd-journald failed to restart with the new configuration"
    fi
fi

# Verify: gia tri hieu luc phai dung (neu co drop-in ten lon hon ghi de -> khoi phuc, bao loi)
if ! l_after="$(check_compliant)"; then
    restore
    die "Effective journald configuration still differs (overridden by a later drop-in?): $l_after"
fi

echo "6.1.1.1.5: configured ${KEYS[*]} in $CONFIG_FILE"
exit 0
