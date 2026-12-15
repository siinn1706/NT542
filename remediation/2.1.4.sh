# shellcheck shell=bash
# CIS 2.1.4 (L1, Manual) - Ensure only approved services are listening on network interfaces
# File nay chua ham sua (remediation) cua muc 2.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# systemctl mask khong ghi de duoc unit admin tu tao trong /etc/systemd/system:
# sao luu file do vao BACKUP_ROOT, disable, xoa roi moi mask.
mask_unit() {
    local u=$1 f
    systemctl mask "$u" >/dev/null 2>&1 && return 0
    f=/etc/systemd/system/$u
    [[ -f $f && ! -L $f ]] || return 1
    backup "$f"
    systemctl disable "$u" >/dev/null 2>&1
    rm -f "$f" && systemctl daemon-reload && systemctl mask "$u" >/dev/null
}

# 2.1.4 (Manual): voi tien trinh nghe ngoai ALLOWED_LISTEN, theo CIS dung va mask unit.
# Unit tim bang `ps -o unit=`; tien trinh trong container (docker-<id>.scope) thi dung container
# va bo tu khoi dong lai. Sao luu danh sach socket truoc khi sua.
fix_2_1_4() {
    local key addr proc pid unit failed=""
    install -d -m 700 "$BACKUP_ROOT" && ss -plntu > "$BACKUP_ROOT/2.1.4-ss-before.txt"
    while read -r key addr proc pid; do
        unit=$(ps -o unit= -p "$pid" 2>/dev/null | xargs)
        case $unit in
            docker-*.scope)
                unit=${unit#docker-}; unit=${unit%.scope}
                docker update --restart=no "$unit" >/dev/null && docker stop "$unit" >/dev/null ||
                    failed+="$proc($key) " ;;
            *.service|*.socket)
                systemctl stop "${unit%.*}.socket" 2>/dev/null
                systemctl stop "$unit"
                mask_unit "$unit" || failed+="$proc($key) "
                systemctl list-unit-files "${unit%.*}.socket" >/dev/null 2>&1 &&
                    mask_unit "${unit%.*}.socket" ;;
            *) failed+="$proc($key) khong co unit; " ;;
        esac
        echo "$key $addr $proc $unit" >> "$BACKUP_ROOT/2.1.4-stopped.txt"
    done < <(listen_violations)
    [[ -z $failed ]] || { DETAIL="khong dung duoc: $failed"; return 2; }
}
