# shellcheck shell=bash
# CIS 4.1.4 (L2, Automated) - Ensure ufw outgoing default is configured
# File nay chua ham sua (remediation) cua muc 4.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# DNS resolver that (khong phai stub 127.0.0.53): DNS_SERVER trong config, hoac lay tu resolvectl.
dns_servers() {
    [[ -n ${DNS_SERVER:-} ]] && { echo "$DNS_SERVER"; return; }
    { resolvectl dns 2>/dev/null; cat /run/systemd/resolve/resolv.conf 2>/dev/null; } |
        grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -v '^127\.' | sort -u
}

# Rule UFW nen (dung chung cho setup.sh victim va fix 4.1.4). Tham so: danh sach DNS.
ufw_base_rules() {
    local d
    ufw allow in from "$CONTROLLER_IP" to any port "$SSH_PORT" proto tcp >/dev/null &&
        ufw allow out to "$CONTROLLER_IP" port "$TLS_PORT" proto tcp >/dev/null || return 1
    for d in $1; do
        ufw allow out to "$d" port 53 proto udp >/dev/null &&
            ufw allow out to "$d" port 53 proto tcp >/dev/null || return 1
    done
    for d in 80/tcp 443/tcp 123/udp 67/udp; do ufw allow out "$d" >/dev/null || return 1; done
}

# 4.1.4: CIS: `ufw default deny outgoing`, va canh bao moi cong chua allow se bi chan.
# Nen truoc khi chan, them rule cho phep nhu setup_firewall cu: SSH vao tu controller;
# ra controller cong TLS; ra DNS; ra 80, 443 (apt), 123/udp (NTP), 67/udp (DHCP).
# Sao luu /etc/ufw va /etc/default/ufw, hen gio 5 phut tu khoi phuc (cis.sh confirm de huy).
fix_4_1_4() {
    local was dns rb
    [[ -n ${CONTROLLER_IP:-} ]] || { DETAIL="thieu CONTROLLER_IP (hosts.env)"; return 2; }
    dns=$(dns_servers)
    [[ -n $dns ]] || { DETAIL="khong tim thay DNS resolver, dat DNS_SERVER"; return 2; }
    was=inactive; ufw status | grep -q '^Status: active' && was=active
    backup /etc/ufw /etc/default/ufw
    rb="cp -a $BACKUP_ROOT/etc/ufw/. /etc/ufw/ && cp -a $BACKUP_ROOT/etc/default/ufw /etc/default/ufw"
    if [[ $was == active ]]; then rb+=" && ufw reload"; else rb+="; ufw --force disable"; fi
    ufw_base_rules "$dns" || { DETAIL="them rule ufw loi"; return 2; }
    arm_rollback ufw "$rb" || return 2
    [[ $was == active ]] || ufw --force enable >/dev/null || { DETAIL="ufw enable loi"; return 2; }
    ufw default deny outgoing >/dev/null || { DETAIL="ufw default loi"; return 2; }
    echo "  -> Mo SSH moi tu controller vao victim; duoc thi chay: sudo playbooks/cis.sh confirm"
}
