# shellcheck shell=bash
# CIS 6.1.1.1.5 (L1, Manual) - Ensure journald log file rotation is configured
# File nay chua ham cham (audit) cua muc 6.1.1.1.5; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.1.1.5 (Manual): gia tri hieu luc (dong cuoi cua moi khoa trong
# `systemd-analyze cat-config systemd/journald.conf`) dung chinh sach JOURNAL_POLICY
# (mac dinh lay theo vi du cua CIS). Kiem gia tri, khong chi kiem co khoa.
audit_6_1_1_1_5() {
    local ev cfg kv k want got bad=""
    ev=$(evfile 6.1.1.1.5)
    cfg=$(systemd-analyze cat-config systemd/journald.conf 2>/dev/null) ||
        { DETAIL="khong doc duoc cau hinh journald"; return 2; }
    printf '%s\n' "$cfg" > "$ev"
    for kv in $JOURNAL_POLICY; do
        k=${kv%%=*} want=${kv#*=}
        got=$(grep -E "^[[:space:]]*$k=" <<< "$cfg" | tail -n1 | cut -d= -f2- | xargs)
        [[ $got == "$want" ]] || bad+="$k=${got:-unset} "
    done
    echo "# chinh sach: $JOURNAL_POLICY | sai: ${bad:-none}" >> "$ev"
    [[ -z $bad ]] && { DETAIL="$JOURNAL_POLICY"; return 0; }
    DETAIL="sai: ${bad% }"; return 1
}
