# shellcheck shell=bash
# Chuong 5 - Access Control.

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

# 5.4.3.1: /etc/shells khong co dong (chua comment) nao chua /nologin.
audit_5_4_3_1() {
    local bad
    bad=$(grep -Ps '^\h*([^#\n\r]+)?/nologin\b' /etc/shells)
    [[ -z $bad ]] && { DETAIL="khong co nologin"; return 0; }
    DETAIL="co: $(paste -sd' ' <<< "$bad")"; return 1
}

# 5.4.3.2: theo script CIS, xet moi file trong /etc/*bashrc, /etc/profile, /etc/profile.d/*.sh
# co nhac TMOUT: file do phai dat TMOUT=n voi 0 < n <= TMOUT_VALUE, co readonly va export.
# FAIL neu file nao dat sai gia tri, nhac TMOUT ma khong dat gia tri (vd unset), hoac khong file nao dat.
audit_5_4_3_2() {
    local f vals v ok="" bad=""
    while IFS= read -r f; do
        vals=$(grep -Po '^([^#\n\r]+)?\bTMOUT=\d+\b' "$f" | awk -F= '{print $NF}')
        [[ -n $vals ]] || { bad+="$f nhac TMOUT khong dat gia tri; "; continue; }
        for v in $vals; do
            (( v > 0 && v <= TMOUT_VALUE )) || bad+="$f TMOUT=$v; "
        done
        grep -Pq '^\h*(typeset\h-xr\hTMOUT=\d+|([^#\n\r]+)?\breadonly\h+TMOUT\b)' "$f" ||
            bad+="$f thieu readonly; "
        grep -Pq '^\h*(typeset\h-xr\hTMOUT=\d+|([^#\n\r]+)?\bexport\b([^#\n\r]+\b)?TMOUT\b)' "$f" ||
            bad+="$f thieu export; "
        ok+="$f "
    done < <(grep -Pls '^([^#\n\r]+)?\bTMOUT\b' /etc/*bashrc /etc/profile /etc/profile.d/*.sh)
    [[ -n $bad ]] && { DETAIL="${bad%; }"; return 1; }
    [[ -n $ok ]] || { DETAIL="TMOUT chua cau hinh"; return 1; }
    DETAIL="TMOUT dung o: ${ok% }"; return 0
}
