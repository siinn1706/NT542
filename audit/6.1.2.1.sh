# shellcheck shell=bash
# CIS 6.1.2.1 (L1, Automated) - Ensure rsyslog is installed
# File nay chua ham cham (audit) cua muc 6.1.2.1; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi goi rsyslog da cai (dpkg-query bao "install ok installed").
# Logic chung o pkg_ok (common/lib.sh).
audit_6_1_2_1() { pkg_ok rsyslog; }
