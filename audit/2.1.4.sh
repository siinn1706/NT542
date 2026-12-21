# shellcheck shell=bash
# CIS 2.1.4 (L1, Manual) - Ensure only approved services are listening on network interfaces
# File nay chua ham cham (audit) cua muc 2.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# Liet ke socket dang nghe ngoai loopback ma cong/giao thuc khong nam trong ALLOWED_LISTEN.
# Moi dong: "port/proto addr process" (process lay tu cot users:(...) cua ss).
listen_violations() {
    ss -Hlntup | awk -v allow=" $ALLOWED_LISTEN " '{
        la = $5; port = la; sub(/.*:/, "", port)
        addr = la; sub(/:[^:]*$/, "", addr)
        if (addr ~ /^127\./ || addr ~ /^\[::1\]/ || addr ~ /%lo$/ || addr ~ /^\[::ffff:127\./) next
        key = port "/" $1
        if (index(allow, " " key " ")) next
        # Socket cua kernel (vd. WireGuard) khong co users:(...): proc=kernel, pid rong.
        proc = "kernel"; pid = ""
        if ($0 ~ /users:\(\("/) {
            proc = $0; sub(/.*users:\(\("/, "", proc); sub(/".*/, "", proc)
            pid = $0; sub(/.*pid=/, "", pid); sub(/[,)].*/, "", pid)
        }
        print key, la, proc, pid
    }'
}

# 2.1.4 (Manual): CIS yeu cau xem `ss -plntu`, moi dich vu nghe tren interface mang phai
# duoc phe duyet. PASS khi moi socket ngoai loopback co port/proto trong ALLOWED_LISTEN.
audit_2_1_4() {
    local ev bad
    ev=$(evfile 2.1.4)
    { echo "# ALLOWED_LISTEN=$ALLOWED_LISTEN"; ss -plntu; } > "$ev"
    bad=$(listen_violations)
    echo "# vi pham: ${bad:-none}" >> "$ev"
    [[ -z $bad ]] && { DETAIL="chi nghe: $ALLOWED_LISTEN"; return 0; }
    DETAIL="nghe ngoai danh sach: $(awk '{printf "%s(%s) ", $1, $3}' <<< "$bad")"
    return 1
}
