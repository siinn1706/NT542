#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 6.1.2.8 - Goi rsyslog-gnutls phai duoc cai dat
# rsyslog-gnutls la module TLS (GnuTLS) cua rsyslog, can de gui log ve may chu
# log tap trung qua kenh MA HOA (port 6514), tranh bi nghe len/gia mao log.
# Dung dpkg-query lay trang thai goi; chi 'install ok installed' moi la da cai day du.
# Output 'Package=..., Installed=True|False'; exit 0 = PASS, 1 = FAIL, 2 = ERROR
# =============================================================================

# Khong dung -e: can doc ma thoat cua dpkg-query
set -uo pipefail
export LC_ALL=C

package="rsyslog-gnutls"

# Khong co dpkg-query (khong phai he Debian/Ubuntu) -> ERROR
if ! command -v dpkg-query >/dev/null 2>&1; then
    echo "dpkg-query unavailable"
    exit 2
fi

# Lay chuoi trang thai goi, vd 'install ok installed' hoac 'deinstall ok config-files'
# (goi da go nhung con file cau hinh)
status="$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null)"
rc=$?

# rc=0: dpkg biet goi nay -> PASS neu trang thai la da cai day du, nguoc lai FAIL
if [[ "$rc" -eq 0 ]]; then
    if [[ "$status" == "install ok installed" ]]; then
        echo "Package=$package, Installed=True"
        exit 0
    fi
    echo "Package=$package, Installed=False, Status=${status:-unknown}"
    exit 1
# rc=1: thuong la 'no packages found' (chua tung cai) -> FAIL;
# loi khac (vd database dpkg bi khoa/hong) -> ERROR
elif [[ "$rc" -eq 1 ]]; then
    err_msg="$(dpkg-query -W -f='${Status}' "$package" 2>&1 >/dev/null || true)"
    if [[ -z "$err_msg" || "$err_msg" == *"no packages found"* ]]; then
        echo "Package=$package, Installed=False"
        exit 1
    fi
    echo "Unable to check package=$package ($err_msg)"
    exit 2
fi

# Ma loi khac -> ERROR
echo "Unable to check package=$package (rc=$rc)"
exit 2
