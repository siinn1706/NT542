# shellcheck shell=bash
# CIS 1.2.2.1 (L1, Manual) - Ensure updates, patches, and additional security software are installed
# File nay chua ham sua (remediation) cua muc 1.2.2.1; playbooks/cis.sh nap tat ca file trong thu muc.

# 1.2.2.1 (Manual): bo hold, apt update, apt upgrade (khong hoi, giu file cau hinh cu),
# cai goi bao mat con thieu. Neu can reboot thi bao lai, khong tu reboot.
fix_1_2_2_1() {
    local holds
    holds=$(apt-mark showhold)
    [[ -z $holds ]] || apt-mark unhold $holds >/dev/null
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || { DETAIL="apt update loi"; return 2; }
    apt-get -y -q -o Dpkg::Options::=--force-confold upgrade >/dev/null ||
        { DETAIL="apt upgrade loi"; return 2; }
    apt-get -y -q install apparmor auditd ufw >/dev/null || { DETAIL="khong cai duoc goi bao mat"; return 2; }
    [[ ! -f /var/run/reboot-required ]] || DETAIL="can reboot victim (cis.sh confirm truoc khi reboot)"
}
