# shellcheck shell=bash
# CIS 6.2.3.30 (L2, Manual) - Ensure the running and on disk configuration is the same
# File nay chua ham sua (remediation) cua muc 6.2.3.30; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.2.3.30 (Manual): CIS: augenrules --load de gop va nap lai luat (xoa luat them tay luc chay).
# Neu audit dang o che do bat bien (enabled 2) thi phai reboot.
fix_6_2_3_30() {
    pkg_ok auditd || DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/dev/null ||
        { DETAIL="khong cai duoc auditd"; return 2; }
    if auditctl -s 2>/dev/null | grep -q 'enabled 2'; then DETAIL="audit bat bien, can reboot"; return 2; fi
    augenrules --load >/dev/null 2>&1 || { DETAIL="augenrules --load loi"; return 2; }
}
