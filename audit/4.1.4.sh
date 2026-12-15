# shellcheck shell=bash
# CIS 4.1.4 (L2, Automated) - Ensure ufw outgoing default is configured
# File nay chua ham cham (audit) cua muc 4.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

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
