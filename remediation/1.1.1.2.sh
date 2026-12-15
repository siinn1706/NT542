# shellcheck shell=bash
# CIS 1.1.1.2 (L1, Automated) - Ensure freevxfs kernel module is not available
# File nay chua ham sua (remediation) cua muc 1.1.1.2; playbooks/cis.sh nap tat ca file trong thu muc.

# Go freevxfs neu dang nap, ghi "install freevxfs /bin/false" + "blacklist freevxfs"
# vao /etc/modprobe.d/60-freevxfs.conf (sao luu truoc). Logic chung o mod_disable (common/lib.sh).
fix_1_1_1_2() { mod_disable freevxfs /etc/modprobe.d/60-freevxfs.conf; }
