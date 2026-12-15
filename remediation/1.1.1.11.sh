# shellcheck shell=bash
# CIS 1.1.1.11 (L1, Manual) - Ensure unused filesystems kernel modules are not available
# File nay chua ham sua (remediation) cua muc 1.1.1.11; playbooks/cis.sh nap tat ca file trong thu muc.

# 1.1.1.11 (Manual): tat moi module LoadableUnused vao /etc/modprobe.d/60-cis-unused-fs.conf.
# Module dang duoc dung thi bo qua va bao lai (CIS canh bao tat module dang dung co the gay loi nang).
fix_1_1_1_11() {
    local m skipped=""
    for m in $(fs_module_groups | awk '$1 == "LoadableUnused" {print $2}'); do
        mod_disable "$m" /etc/modprobe.d/60-cis-unused-fs.conf || skipped+="$m "
    done
    [[ -z $skipped ]] || { DETAIL="bo qua module dang dung: $skipped"; return 2; }
}
