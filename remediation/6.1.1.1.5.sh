# shellcheck shell=bash
# CIS 6.1.1.1.5 (L1, Manual) - Ensure journald log file rotation is configured
# File nay chua ham sua (remediation) cua muc 6.1.1.1.5; playbooks/cis.sh nap tat ca file trong thu muc.

# 6.1.1.1.5 (Manual): ghi /etc/systemd/journald.conf.d/60-cis-rotation.conf theo JOURNAL_POLICY.
# File ten sau (vd 99-*.conf) se de len, nen comment cac khoa nay o drop-in /etc khac. Restart journald.
fix_6_1_1_1_5() {
    local out=/etc/systemd/journald.conf.d/60-cis-rotation.conf f keys kv
    keys=$(for kv in $JOURNAL_POLICY; do printf '%s|' "${kv%%=*}"; done)
    for f in /etc/systemd/journald.conf.d/*.conf; do
        [[ -f $f && $f != "$out" ]] && comment_lines "^[[:space:]]*(${keys%|})=" "$f"
    done
    backup "$out"
    mkdir -p "${out%/*}"
    { echo "[Journal]"; printf '%s\n' $JOURNAL_POLICY; } > "$out"
    chmod 644 "$out"
    systemctl restart systemd-journald
}
