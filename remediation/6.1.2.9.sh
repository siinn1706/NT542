# shellcheck shell=bash
# CIS 6.1.2.9 (L2, Automated) - Ensure rsyslog is configured to send logs to a remote log host using gtls
# File nay chua ham sua (remediation) cua muc 6.1.2.9; playbooks/cis.sh nap tat ca file trong thu muc.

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
