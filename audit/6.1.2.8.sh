# shellcheck shell=bash
# CIS 6.1.2.8 (L2, Automated) - Ensure rsyslog-gnutls is installed
# File nay chua ham cham (audit) cua muc 6.1.2.8; playbooks/cis.sh nap tat ca file trong thu muc.

# PASS khi goi rsyslog-gnutls da cai (dpkg-query bao "install ok installed").
# Logic chung o pkg_ok (common/lib.sh).
audit_6_1_2_8() { pkg_ok rsyslog-gnutls; }
