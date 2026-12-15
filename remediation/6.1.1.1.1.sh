# shellcheck shell=bash
# CIS 6.1.1.1.1 (L1, Automated) - Ensure journald service is active
# File nay chua ham sua (remediation) cua muc 6.1.1.1.1; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.1.1.1: CIS: unmask, enable --now systemd-journald.
fix_6_1_1_1_1() {
    systemctl unmask systemd-journald.service &&
        systemctl --now enable systemd-journald.service 2>/dev/null ||
        systemctl start systemd-journald.service
}
