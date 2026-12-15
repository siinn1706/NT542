# shellcheck shell=bash
# Chuong 1 - sua. Moi ham sao luu file truoc khi sua (common/lib.sh: backup), tra 0 khi da sua.

# 1.1.1.1-3: go module neu dang nap, ghi install /bin/false + blacklist vao /etc/modprobe.d/60-<mod>.conf.
fix_1_1_1_1() { mod_disable cramfs /etc/modprobe.d/60-cramfs.conf; }
fix_1_1_1_2() { mod_disable freevxfs /etc/modprobe.d/60-freevxfs.conf; }
fix_1_1_1_3() { mod_disable hfs /etc/modprobe.d/60-hfs.conf; }

# 1.1.1.11 (Manual): tat moi module LoadableUnused vao /etc/modprobe.d/60-cis-unused-fs.conf.
# Module dang duoc dung thi bo qua va bao lai (CIS canh bao tat module dang dung co the gay loi nang).
fix_1_1_1_11() {
    local m skipped=""
    for m in $(fs_module_groups | awk '$1 == "LoadableUnused" {print $2}'); do
        mod_disable "$m" /etc/modprobe.d/60-cis-unused-fs.conf || skipped+="$m "
    done
    [[ -z $skipped ]] || { DETAIL="bo qua module dang dung: $skipped"; return 2; }
}

# 1.2.1.4: chown root:root, chmod u=rwx,g=rx,o=rx (lenh remediation CIS). Sao luu quyen cu.
fix_1_2_1_4() {
    local d=/etc/apt/trusted.gpg.d
    install -d -m 700 "$BACKUP_ROOT" && stat -c '%a %U %G %n' "$d" >> "$BACKUP_ROOT/perms.txt"
    chown root:root "$d" && chmod u=rwx,g=rx,o=rx "$d"
}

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

# 1.5.2: fs.protected_symlinks = 1 vao /etc/sysctl.d/60-fs_sysctl.conf.
fix_1_5_2() { sysctl_set fs.protected_symlinks 1; }
