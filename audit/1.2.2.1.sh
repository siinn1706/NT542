# shellcheck shell=bash
# CIS 1.2.2.1 (L1, Manual) - Ensure updates, patches, and additional security software are installed
# File nay chua ham cham (audit) cua muc 1.2.2.1; playbooks/cis.sh nap tat ca file trong thu muc.

# 1.2.2.1 (Manual): theo CIS chay apt update roi apt -s upgrade, khong con goi nang cap,
# khong can reboot. Them: khong co goi bi hold, co du apparmor/auditd/ufw.
audit_1_2_2_1() {
    local ev up holds miss="" p note=""
    ev=$(evfile 1.2.2.1)
    apt-get update -qq >/dev/null 2>&1 || note="apt update loi; "
    up=$(apt-get -s upgrade 2>/dev/null | awk '/^[0-9]+ upgraded/ {print $1}')
    holds=$(apt-mark showhold)
    for p in apparmor auditd ufw; do pkg_ok "$p" || miss+="$p "; done
    DETAIL=$note
    {
        echo "# apt lists: $(ls -t --time-style=+%F_%T -l /var/lib/apt/lists/*Release 2>/dev/null | head -n1 | awk '{print $6}')"
        echo "# apt-get -s upgrade"; apt-get -s upgrade 2>&1 | grep -E '^(Inst|[0-9]+ upgraded)'
        echo "# apt-mark showhold"; echo "$holds"
        echo "# reboot-required"; cat /var/run/reboot-required 2>/dev/null
        echo "# thieu: $miss"
    } > "$ev"
    [[ ${up:-x} == 0 ]] || { DETAIL+="con ${up:-?} goi can nang cap"; return 1; }
    [[ -z $holds ]] || { DETAIL+="goi bi hold: $(paste -sd' ' <<< "$holds")"; return 1; }
    [[ -z $miss ]] || { DETAIL+="chua cai: $miss"; return 1; }
    [[ ! -f /var/run/reboot-required ]] || { DETAIL+="can reboot de nap ban cap nhat"; return 1; }
    DETAIL+="da cap nhat het, khong can reboot"; return 0
}
