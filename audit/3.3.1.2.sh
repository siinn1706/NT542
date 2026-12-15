# shellcheck shell=bash
# CIS 3.3.1.2 (L1, Automated) - Ensure net.ipv4.conf.all.forwarding is configured
# File nay chua ham cham (audit) cua muc 3.3.1.2; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi net.ipv4.conf.all.forwarding = 0 khi dang chay va trong file sysctl duoc nap sau cung.
# Logic chung o sysctl_ok (common/lib.sh).
audit_3_3_1_2() { sysctl_ok net.ipv4.conf.all.forwarding 0; }
