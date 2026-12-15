# shellcheck shell=bash
# CIS 3.3.1.3 (L1, Automated) - Ensure net.ipv4.conf.default.forwarding is configured
# File nay chua ham sua (remediation) cua muc 3.3.1.3; playbooks/cis.sh nap tat ca file trong thu muc.

# Ghi net.ipv4.conf.default.forwarding = 0 vao /etc/sysctl.d/60-ipv4_sysctl.conf roi sysctl --system.
# Logic chung o sysctl_set (common/lib.sh).
fix_3_3_1_3() { sysctl_set net.ipv4.conf.default.forwarding 0; }
