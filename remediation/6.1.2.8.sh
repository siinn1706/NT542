# shellcheck shell=bash
# CIS 6.1.2.8 (L2, Automated) - Ensure rsyslog-gnutls is installed
# File nay chua ham sua (remediation) cua muc 6.1.2.8; playbooks/cis.sh nap tat ca file trong thu muc.

# apt install rsyslog-gnutls (driver gtls cho 6.1.2.9).
fix_6_1_2_8() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsyslog-gnutls >/dev/null; }
