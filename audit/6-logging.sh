# shellcheck shell=bash
# Chuong 6 - Logging and Auditing.

# 6.1.1.1.1: systemd-journald da nap va dang active.
audit_6_1_1_1_1() {
    local st
    st=$(systemctl is-active systemd-journald.service 2>/dev/null)
    DETAIL="systemd-journald $st"
    [[ $st == active ]]
}

# Dong tmpfiles trong /etc/tmpfiles.d dat quyen rong cho journal:
# file (f/F/w/z/Z) rong hon 0640, thu muc (d/D/v/q/Q) co g+w hoac o+w. Bo qua mode dang ~ hoac -.
journal_tmpfiles_bad() {
    awk '
        function has(m, b) { return int(m / b) % 2 }
        $2 !~ /^\/(var|run)\/log\/journal/ || $3 !~ /^[0-7]+$/ {next}
        {
            m = 0; for (i = 1; i <= length($3); i++) m = m * 8 + substr($3, i, 1)
            t = substr($1, 1, 1)
            if (t ~ /[fFwZ]/) bad = has(m, 16) || has(m, 8) || has(m, 4) || has(m, 2) || has(m, 1)
            else if (t ~ /[dDvqQz]/) bad = has(m, 16) || has(m, 2)
            else bad = 0
            if (bad) print FILENAME ":" FNR ": " $0
        }' /etc/tmpfiles.d/*.conf 2>/dev/null
}

# 6.1.1.1.4 (Manual): theo CIS file journal phai 0640 hoac chat hon (xet ca cau hinh tmpfiles).
# PASS khi: file trong /var/log/journal va /run/log/journal khong co g+wx, o+rwx;
# thu muc khong co g+w, o+w; chu root, nhom systemd-journal; /etc/tmpfiles.d khong noi rong quyen.
audit_6_1_1_1_4() {
    local ev d files dirs owner tmp
    ev=$(evfile 6.1.1.1.4)
    d=$(ls -d /var/log/journal /run/log/journal 2>/dev/null)
    [[ -n $d ]] || { DETAIL="khong co thu muc journal"; return 2; }
    # shellcheck disable=SC2086
    {
        find $d -exec stat -c '%a %U %G %n' {} +
        command -v getfacl >/dev/null && getfacl -R -p $d 2>/dev/null
        echo "# /etc/tmpfiles.d"; grep -Hs journal /etc/tmpfiles.d/*.conf
    } > "$ev"
    # shellcheck disable=SC2086
    files=$(find $d -type f -perm /g+wx,o+rwx | head -n3 | paste -sd' ')
    # shellcheck disable=SC2086
    dirs=$(find $d -type d -perm /g+w,o+w | head -n3 | paste -sd' ')
    # shellcheck disable=SC2086
    owner=$(find $d \( ! -user root -o ! -group systemd-journal \) | head -n3 | paste -sd' ')
    tmp=$(journal_tmpfiles_bad | head -n2 | paste -sd' ')
    [[ -z $files ]] || { DETAIL="file quyen rong: $files"; return 1; }
    [[ -z $dirs ]] || { DETAIL="thu muc ghi duoc boi g/o: $dirs"; return 1; }
    [[ -z $owner ]] || { DETAIL="sai chu/nhom: $owner"; return 1; }
    [[ -z $tmp ]] || { DETAIL="tmpfiles noi quyen: $tmp"; return 1; }
    DETAIL="file <= 0640, root:systemd-journal"; return 0
}

# 6.1.1.1.5 (Manual): gia tri hieu luc (dong cuoi cua moi khoa trong
# `systemd-analyze cat-config systemd/journald.conf`) dung chinh sach JOURNAL_POLICY
# (mac dinh lay theo vi du cua CIS). Kiem gia tri, khong chi kiem co khoa.
audit_6_1_1_1_5() {
    local ev cfg kv k want got bad=""
    ev=$(evfile 6.1.1.1.5)
    cfg=$(systemd-analyze cat-config systemd/journald.conf 2>/dev/null) ||
        { DETAIL="khong doc duoc cau hinh journald"; return 2; }
    printf '%s\n' "$cfg" > "$ev"
    for kv in $JOURNAL_POLICY; do
        k=${kv%%=*} want=${kv#*=}
        got=$(grep -E "^[[:space:]]*$k=" <<< "$cfg" | tail -n1 | cut -d= -f2- | xargs)
        [[ $got == "$want" ]] || bad+="$k=${got:-unset} "
    done
    echo "# chinh sach: $JOURNAL_POLICY | sai: ${bad:-none}" >> "$ev"
    [[ -z $bad ]] && { DETAIL="$JOURNAL_POLICY"; return 0; }
    DETAIL="sai: ${bad% }"; return 1
}

# 6.1.2.1, 6.1.2.8: goi rsyslog va rsyslog-gnutls da cai.
audit_6_1_2_1() { pkg_ok rsyslog; }
audit_6_1_2_8() { pkg_ok rsyslog-gnutls; }

# 6.1.2.2: rsyslog enabled va active.
audit_6_1_2_2() {
    local en ac
    en=$(systemctl is-enabled rsyslog 2>/dev/null) ac=$(systemctl is-active rsyslog 2>/dev/null)
    DETAIL="rsyslog ${en:-?}/${ac:-?}"
    [[ $en == enabled && $ac == active ]]
}

# Noi dung cau hinh rsyslog (bo comment), moi action(...) nam tren mot dong de de kiem.
rsyslog_conf() {
    cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | sed 's/[[:space:]]*#.*//' | tr '\n' ' ' |
        sed 's/action(/\naction(/g; s/)/)\n/g'
}

# 6.1.2.9: CIS yeu cau StreamDriver="gtls" cho forward. PASS khi co `*.* action(type="omfwd")`
# dung TCP, StreamDriver gtls, StreamDriverMode 1, AuthMode x509/name, PermittedPeers khac rong;
# khong con forward khong TLS (@host, @@host, omfwd thieu gtls); `rsyslogd -N1` hop le.
audit_6_1_2_9() {
    local conf fwd good plain
    conf=$(rsyslog_conf)
    fwd=$(grep -i 'type="omfwd"' <<< "$conf")
    good=$(grep -i 'protocol="tcp"' <<< "$fwd" | grep -i 'StreamDriver="gtls"' |
        grep -i 'StreamDriverMode="1"' | grep -i 'StreamDriverAuthMode="x509/name"' |
        grep -iE 'StreamDriverPermittedPeers="[^"]+"')
    plain=$(grep -iv 'StreamDriver="gtls"' <<< "$fwd")
    plain+=$(cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | grep -E '^[^#$]*[[:space:]]@@?[[:alnum:][]')
    [[ -z $plain ]] || { DETAIL="con forward khong TLS: $(head -n1 <<< "$plain" | cut -c1-80)"; return 1; }
    [[ -n $good ]] || { DETAIL="chua co forward gtls x509/name"; return 1; }
    rsyslog_conf | grep -B1 -i 'StreamDriver="gtls"' | grep -q '\*\.\*' ||
        { DETAIL="forward gtls khong ap dung cho *.*"; return 1; }
    rsyslogd -N1 >/dev/null 2>&1 || { DETAIL="rsyslogd -N1 loi"; return 1; }
    DETAIL="forward *.* qua gtls, x509/name"; return 0
}

# 6.2.3.30 (Manual): CIS: `augenrules --check` bao "No change". Them: so luat dang chay
# (`auditctl -l`) bang so dong -a/-w trong /etc/audit/audit.rules (bat luat them tay luc chay).
audit_6_2_3_30() {
    local ev chk run disk
    ev=$(evfile 6.2.3.30)
    pkg_ok auditd || return 1
    chk=$(augenrules --check 2>&1)
    run=$(auditctl -l 2>/dev/null | grep -c '^-[aw] ')
    disk=$(grep -c '^-[aw] ' /etc/audit/audit.rules 2>/dev/null)
    { echo "$chk"; echo "# auditctl -l"; auditctl -l; echo "# audit.rules"; cat /etc/audit/audit.rules; } > "$ev" 2>&1
    grep -q 'No change' <<< "$chk" || { DETAIL="rules.d chua gop vao audit.rules"; return 1; }
    [[ $run == "$disk" ]] || { DETAIL="luat dang chay $run, tren dia $disk"; return 1; }
    DETAIL="dang chay = tren dia ($disk luat)"; return 0
}
