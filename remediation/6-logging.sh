# shellcheck shell=bash
# Chuong 6 - sua.

# 6.1.1.1.1: CIS: unmask, enable --now systemd-journald.
fix_6_1_1_1_1() {
    systemctl unmask systemd-journald.service &&
        systemctl --now enable systemd-journald.service 2>/dev/null ||
        systemctl start systemd-journald.service
}

# 6.1.1.1.4 (Manual): comment dong tmpfiles noi quyen journal; dua file journal ve 0640 (bo g+wx,
# o+rwx), thu muc bo g+w, o+w; chu root, nhom systemd-journal. Quyen cu luu vao perms.txt.
fix_6_1_1_1_4() {
    local d f n
    d=$(ls -d /var/log/journal /run/log/journal 2>/dev/null)
    # journal_tmpfiles_bad in "file:dong: noi dung"; comment dung dong do.
    while IFS=: read -r f n _; do
        backup "$f" && sed -i "${n}s/^/# CIS: /" "$f"
    done < <(journal_tmpfiles_bad)
    install -d -m 700 "$BACKUP_ROOT"
    # shellcheck disable=SC2086
    find $d -exec stat -c '%a %U %G %n' {} + >> "$BACKUP_ROOT/perms.txt"
    # shellcheck disable=SC2086
    chown -R root:systemd-journal $d && find $d -type f -exec chmod g-wx,o-rwx {} + &&
        find $d -type d -exec chmod g-w,o-w {} +
}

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

# 6.1.2.1, 6.1.2.8: apt install rsyslog / rsyslog-gnutls.
fix_6_1_2_1() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsyslog >/dev/null; }
fix_6_1_2_8() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsyslog-gnutls >/dev/null; }

# 6.1.2.2: unmask, enable, start rsyslog.
fix_6_1_2_2() { systemctl unmask rsyslog.service && systemctl enable --now rsyslog.service; }

# 6.1.2.9: can CIS_APPROVE_TLS=true va cert do setup.sh dat vao /etc/rsyslog-tls.
# Doi file forward khong TLS thanh .disabled (dong trong rsyslog.conf thi comment), ghi
# /etc/rsyslog.d/60-cis-tls-forward.conf: *.* omfwd tcp gtls, mode 1, x509/name, chi nhan
# cert ten CONTROLLER_NAME, hang doi LinkedList, thu lai mai. rsyslogd -N1 loi thi khoi phuc.
fix_6_1_2_9() {
    local tls=/etc/rsyslog-tls out=/etc/rsyslog.d/60-cis-tls-forward.conf f
    for f in ca.crt victim.crt victim.key; do
        [[ -r $tls/$f ]] || { DETAIL="thieu $tls/$f, chay setup.sh victim"; return 2; }
    done
    [[ -n ${CONTROLLER_IP:-} ]] || { DETAIL="thieu CONTROLLER_IP"; return 2; }
    for f in /etc/rsyslog.d/*.conf; do
        [[ $f == "$out" ]] && continue
        if grep -Eq '^[^#$]*[[:space:]]@@?[[:alnum:][]' "$f" ||
           { grep -qi 'omfwd' "$f" && ! grep -qi 'StreamDriver="gtls"' "$f"; }; then
            backup "$f" "$f.disabled"; mv "$f" "$f.disabled"
        fi
    done
    comment_lines '^[^#$]*[[:space:]]@@?[[:alnum:][]' /etc/rsyslog.conf
    backup "$out"
    cat > "$out" <<EOF
# CIS 6.1.2.9: gui moi log toi controller qua TLS (mTLS, x509/name)
global(
    DefaultNetstreamDriverCAFile="$tls/ca.crt"
    DefaultNetstreamDriverCertFile="$tls/victim.crt"
    DefaultNetstreamDriverKeyFile="$tls/victim.key"
)
*.* action(
    type="omfwd"
    target="$CONTROLLER_IP"
    port="$TLS_PORT"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="$CONTROLLER_NAME"
    queue.type="LinkedList"
    action.resumeRetryCount="-1"
)
EOF
    chmod 644 "$out"
    if ! rsyslogd -N1 >/dev/null 2>&1; then
        restore_rule; DETAIL="rsyslogd -N1 loi, da khoi phuc"; return 2
    fi
    systemctl restart rsyslog || { restore_rule; systemctl restart rsyslog; DETAIL="restart rsyslog loi, da khoi phuc"; return 2; }
}

# 6.2.3.30 (Manual): CIS: augenrules --load de gop va nap lai luat (xoa luat them tay luc chay).
# Neu audit dang o che do bat bien (enabled 2) thi phai reboot.
fix_6_2_3_30() {
    pkg_ok auditd || DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/dev/null ||
        { DETAIL="khong cai duoc auditd"; return 2; }
    if auditctl -s 2>/dev/null | grep -q 'enabled 2'; then DETAIL="audit bat bien, can reboot"; return 2; fi
    augenrules --load >/dev/null 2>&1 || { DETAIL="augenrules --load loi"; return 2; }
}
