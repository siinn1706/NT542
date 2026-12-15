# shellcheck shell=bash
# CIS 1.1.1.1 (L1, Automated) - Ensure cramfs kernel module is not available
# File nay chua ham sua (remediation) cua muc 1.1.1.1; playbooks/cis.sh nap tat ca file trong thu muc.

# Go cramfs neu dang nap, ghi "install cramfs /bin/false" + "blacklist cramfs"
# vao /etc/modprobe.d/60-cramfs.conf (sao luu truoc). Logic chung o mod_disable (common/lib.sh).
fix_1_1_1_1() { mod_disable cramfs /etc/modprobe.d/60-cramfs.conf; }
