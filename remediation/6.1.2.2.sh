# shellcheck shell=bash
# CIS 6.1.2.2 (L1, Automated) - Ensure rsyslog service is enabled and active
# File nay chua ham sua (remediation) cua muc 6.1.2.2; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.2.2: unmask, enable, start rsyslog.
fix_6_1_2_2() { systemctl unmask rsyslog.service && systemctl enable --now rsyslog.service; }
