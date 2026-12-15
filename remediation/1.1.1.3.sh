# shellcheck shell=bash
# CIS 1.1.1.3 (L1, Automated) - Ensure hfs kernel module is not available
# File nay chua ham sua (remediation) cua muc 1.1.1.3; playbooks/cis.sh nap tat ca file trong thu muc.

# Go hfs neu dang nap, ghi "install hfs /bin/false" + "blacklist hfs"
# vao /etc/modprobe.d/60-hfs.conf (sao luu truoc). Logic chung o mod_disable (common/lib.sh).
fix_1_1_1_3() { mod_disable hfs /etc/modprobe.d/60-hfs.conf; }
