#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 4.1.4 - Ensure ufw outgoing default is configured
# Yeu cau: UFW dang bat (active) va chinh sach mac dinh cho chieu RA la
# deny hoac reject (chi cho ra nhung gi duoc mo ro rang).
# Output: 1 dong chinh sach (vd 'deny (outgoing)') hoac 'inactive'
# exit 0 = PASS, 1 = FAIL (allow hoac UFW tat), 2 = ERROR
# =============================================================================

# Che do an toan; PATH them /usr/sbin, /sbin vi lenh ufw nam o day
set -euo pipefail

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

# CIS_TEST_ROOT chi dung khi test; chay that bat buoc root (ufw status can root)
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

# Chua cai UFW -> khong danh gia duoc -> ERROR
if ! command -v ufw >/dev/null 2>&1; then
    echo "ERROR: UFW is not installed" >&2
    exit 2
fi

# Doc trang thai chi tiet: co dong 'Status: active' va
# 'Default: deny (incoming), allow (outgoing), disabled (routed)'
if ! l_status="$(ufw status verbose 2>/dev/null)"; then
    echo "ERROR: Cannot read UFW status" >&2
    exit 2
fi

# UFW dang TAT -> firewall khong co hieu luc -> FAIL
if grep -Eq '^Status:[[:space:]]+inactive([[:space:]]|$)' <<< "$l_status"; then
    echo "inactive"
    exit 1
fi

if ! grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<< "$l_status"; then
    echo "ERROR: Unknown UFW status" >&2
    exit 2
fi

# Tach dong 'Default:' theo dau phay, lay phan ket thuc bang '(outgoing)'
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

# deny/reject -> PASS; allow -> FAIL; gia tri la -> ERROR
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
