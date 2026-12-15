# shellcheck shell=bash
# CIS 6.1.2.1 (L1, Automated) - Ensure rsyslog is installed
# File nay chua ham sua (remediation) cua muc 6.1.2.1; playbooks/cis.sh nap tat ca file trong thu muc.

# apt install rsyslog.
fix_6_1_2_1() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsyslog >/dev/null; }
