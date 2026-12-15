# shellcheck shell=bash
# CIS 6.1.2.9 (L2, Automated) - Ensure rsyslog is configured to send logs to a remote log host using gtls
# File nay chua ham cham (audit) cua muc 6.1.2.9; playbooks/cis.sh nap tat ca file trong thu muc.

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
