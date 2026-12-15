# shellcheck shell=bash
# CIS 5.4.3.2 (L2, Automated) - Ensure default user shell timeout is configured
# File nay chua ham sua (remediation) cua muc 5.4.3.2; playbooks/cis.sh nap tat ca file trong thu muc.

# 5.4.3.2: comment moi dong TMOUT o cac file shell khac, roi ghi /etc/profile.d/50-tmout.sh.
# Dung dang 3 dong ma CIS van chap nhan (TMOUT=900, readonly, export) thay cho typeset -xr,
# vi /etc/profile.d con duoc dash (sh) doc va dash khong co typeset.
fix_5_4_3_2() {
    local f out=/etc/profile.d/50-tmout.sh
    for f in /etc/*bashrc /etc/profile /etc/profile.d/*.sh; do
        [[ -f $f && $f != "$out" ]] && comment_lines '^[^#]*\bTMOUT\b' "$f"
    done
    backup "$out"
    printf '# CIS 5.4.3.2: het phien shell sau %s giay\nTMOUT=%s\nreadonly TMOUT\nexport TMOUT\n' "$TMOUT_VALUE" "$TMOUT_VALUE" > "$out"
    chmod 644 "$out"
}
