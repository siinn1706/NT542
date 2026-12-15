# shellcheck shell=bash
# CIS 5.1.24 (L2, Automated) - Ensure sshd ListenAddress is configured
# File nay chua ham sua (remediation) cua muc 5.1.24; playbooks/cis.sh nap tat ca file trong thu muc.

# 5.1.24: CIS: tao file .conf trong /etc/ssh/sshd_config.d dat ListenAddress <IP private>:22.
# Can CIS_APPROVE_SSH=true. ListenAddress cong don, nen file khac dat dia chi khac -> ERROR.
# File ten 00-... de duoc doc truoc. Hen gio 5 phut tu khoi phuc; sshd -t loi thi khoi phuc ngay.
# Ubuntu 24.04 dung ssh.socket: daemon-reload de generator doc ListenAddress, roi restart socket.
fix_5_1_24() {
    local ip want f=/etc/ssh/sshd_config.d/00-cis-5.1.24.conf other rb restart
    ip=$(my_ip)
    [[ -n $ip ]] || { DETAIL="khong xac dinh duoc IP private"; return 2; }
    want="$ip:$SSH_PORT"
    other=$(grep -HiE '^[[:space:]]*ListenAddress' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null |
        grep -v "^$f:" | grep -viE "ListenAddress[[:space:]]+($want|$ip)[[:space:]]*$")
    [[ -z $other ]] || { DETAIL="ListenAddress khac o: $(head -n1 <<< "$other")"; return 2; }
    restart="systemctl daemon-reload; if systemctl is-active --quiet ssh.socket; then systemctl restart ssh.socket; systemctl is-active --quiet ssh.service && systemctl restart ssh.service; else systemctl restart ssh.service; fi"
    backup "$f"
    rb="if [[ -e $BACKUP_ROOT$f ]]; then cp -a $BACKUP_ROOT$f $f; else rm -f $f; fi; $restart"
    arm_rollback ssh "$rb" || return 2
    printf '# CIS 5.1.24\nListenAddress %s\n' "$want" > "$f" && chmod 600 "$f"
    if ! sshd_T >/dev/null || ! sshd -t; then
        bash -c "$rb"; systemctl stop cis-rollback-ssh.timer
        DETAIL="sshd -t loi, da khoi phuc"; return 2
    fi
    bash -c "$restart"
    sleep 2
    echo "  -> Mo SSH moi tu controller vao $want; duoc thi chay: sudo playbooks/cis.sh confirm"
}
