# shellcheck shell=bash
# CIS 5.1.24 (L2, Automated) - Ensure sshd ListenAddress is configured
# File nay chua ham cham (audit) cua muc 5.1.24; playbooks/cis.sh nap tat ca file trong thu muc.

# sshd -T can /run/sshd; voi ssh.socket thu muc nay chi co khi da co ket noi.
sshd_T() { [[ -d /run/sshd ]] || mkdir -p -m 755 /run/sshd; sshd -T 2>/dev/null; }

# 5.1.24: `sshd -T` co listenaddress la IP private cua may (chi dung IP do, cong SSH_PORT),
# va `ss` cho thay cong SSH chi nghe tren IP do (Ubuntu 24.04 dung ssh.socket).
audit_5_1_24() {
    local ip want conf run
    ip=$(my_ip)
    [[ -n $ip ]] || { DETAIL="khong xac dinh duoc IP private (CONTROLLER_IP?)"; return 2; }
    want="$ip:$SSH_PORT"
    conf=$(sshd_T | awk '$1 == "listenaddress" {print $2}' | sort -u | paste -sd' ')
    run=$(ss -Hltn "sport = :$SSH_PORT" | awk '{print $4}' | sort -u | paste -sd' ')
    [[ $conf == "$want" ]] || { DETAIL="listenaddress: ${conf:-?} (can $want)"; return 1; }
    [[ $run == "$want" ]] || { DETAIL="dang nghe: ${run:-none} (can $want)"; return 1; }
    DETAIL="listenaddress $want"; return 0
}
