# shellcheck shell=bash
# CIS 6.2.3.30 (L2, Manual) - Ensure the running and on disk configuration is the same
# File nay chua ham cham (audit) cua muc 6.2.3.30; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.2.3.30 (Manual): CIS: `augenrules --check` bao "No change". Them: so luat dang chay
# (`auditctl -l`) bang so dong -a/-w trong /etc/audit/audit.rules (bat luat them tay luc chay).
audit_6_2_3_30() {
    local ev chk run disk
    ev=$(evfile 6.2.3.30)
    pkg_ok auditd || return 1
    chk=$(augenrules --check 2>&1)
    run=$(auditctl -l 2>/dev/null | grep -c '^-[aw] ')
    disk=$(grep -c '^-[aw] ' /etc/audit/audit.rules 2>/dev/null)
    { echo "$chk"; echo "# auditctl -l"; auditctl -l; echo "# audit.rules"; cat /etc/audit/audit.rules; } > "$ev" 2>&1
    grep -q 'No change' <<< "$chk" || { DETAIL="rules.d chua gop vao audit.rules"; return 1; }
    [[ $run == "$disk" ]] || { DETAIL="luat dang chay $run, tren dia $disk"; return 1; }
    DETAIL="dang chay = tren dia ($disk luat)"; return 0
}
