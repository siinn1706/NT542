# shellcheck shell=bash
# Chuong 4 - Host Based Firewall.

# 4.1.4: `ufw status verbose` co chinh sach outgoing mac dinh la deny hoac reject.
# UFW tat thi khong co dong Default nen cung FAIL.
audit_4_1_4() {
    local st out
    st=$(ufw status verbose 2>/dev/null) || { DETAIL="khong doc duoc ufw"; return 2; }
    out=$(awk -F, '$1 ~ /Default/ {print $2}' <<< "$st" | xargs)
    grep -q '^Status: active' <<< "$st" || { DETAIL="ufw inactive"; return 1; }
    [[ $out == "deny (outgoing)" || $out == "reject (outgoing)" ]] &&
        { DETAIL="outgoing: $out"; return 0; }
    DETAIL="outgoing: ${out:-?}"; return 1
}
