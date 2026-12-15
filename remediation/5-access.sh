# shellcheck shell=bash
# Chuong 5 - sua.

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

# 5.4.3.1: xoa moi dong chua nologin trong /etc/shells (sao luu truoc).
fix_5_4_3_1() {
    backup /etc/shells
    sed -i '/nologin/d' /etc/shells
}

# 5.4.3.2: comment moi dong TMOUT o cac file shell khac, roi ghi /etc/profile.d/50-tmout.sh.
# Dung dang 3 dong ma CIS van chap nhan (TMOUT=900, readonly, export) thay cho typeset -xr,
# vi /etc/profile.d con duoc dash (sh) doc va dash khong co typeset.
fix_5_4_3_2() {
    local f out=/etc/profile.d/50-tmout.sh
    for f in /etc/*bashrc /etc/profile /etc/profile.d/*.sh; do
        [[ -f $f && $f != "$out" ]] && comment_lines '^[^#]*\bTMOUT\b' "$f"
    done
    backup "$out"
    printf '# CIS 5.4.3.2: het phien shell sau %s giay\nTMOUT=%s\nreadonly TMOUT\nexport TMOUT\n' "$TMOUT_VALUE" "$TMOUT_VALUE" > "$out"
    chmod 644 "$out"
}
