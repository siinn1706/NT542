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

# Dung dich vu dang nghe cong $1 (dang port/proto). In ra ten unit/container da dung.
# - Socket khong co PID la cua kernel: neu cong la ListenPort cua interface WireGuard thi
#   dung va mask wg-quick@<if>.
# - docker-proxy thuoc docker.service: chi dung container publish cong do, khong dung ca Docker
#   (ung dung cis-nginx cung chay tren Docker).
# - Tien trinh trong container (docker-<id>.scope): dung container va bo tu khoi dong lai.
# - Con lai: dung va mask unit (kem .socket neu co).
stop_listener() {
    local key=$1 proc=$2 pid=$3 port=${1%/*} unit ifc ids
    if [[ -z $pid ]]; then
        ifc=$(wg show all listen-port 2>/dev/null | awk -v p="$port" '$2 == p {print $1; exit}')
        [[ -n $ifc ]] || return 1
        systemctl stop "wg-quick@$ifc" 2>/dev/null
        ip link show "$ifc" >/dev/null 2>&1 && wg-quick down "$ifc" >/dev/null 2>&1
        mask_unit "wg-quick@$ifc.service" || return 1
        ! ip link show "$ifc" >/dev/null 2>&1 && echo "wg-quick@$ifc"
        return
    fi
    if [[ $proc == docker-proxy ]]; then
        ids=$(docker ps -q --filter "publish=$key")
        [[ -n $ids ]] || return 1
        # shellcheck disable=SC2086
        docker update --restart=no $ids >/dev/null && docker stop $ids >/dev/null && echo "container:$ids"
        return
    fi
    unit=$(ps -o unit= -p "$pid" 2>/dev/null | xargs)
    case $unit in
        docker-*.scope)
            unit=${unit#docker-}; unit=${unit%.scope}
            docker update --restart=no "$unit" >/dev/null && docker stop "$unit" >/dev/null &&
                echo "container:$unit" ;;
        *.service|*.socket)
            systemctl stop "${unit%.*}.socket" 2>/dev/null
            systemctl stop "$unit"
            mask_unit "$unit" || return 1
            systemctl list-unit-files "${unit%.*}.socket" >/dev/null 2>&1 &&
                mask_unit "${unit%.*}.socket"
            echo "$unit" ;;
        *) return 1 ;;
    esac
}

# 2.1.4 (Manual): voi dich vu nghe ngoai ALLOWED_LISTEN, theo CIS dung va mask unit.
# Moi port/proto chi xu ly mot lan: socket IPv4 va IPv6 cua cung tien trinh la mot dich vu,
# dung xong socket dau thi socket sau khong con PID. Sao luu danh sach socket truoc khi sua.
fix_2_1_4() {
    local key addr proc pid done_keys=" " failed="" what
    install -d -m 700 "$BACKUP_ROOT" && ss -plntu > "$BACKUP_ROOT/2.1.4-ss-before.txt"
    while read -r key addr proc pid; do
        [[ $done_keys == *" $key "* ]] && continue
        done_keys+="$key "
        if what=$(stop_listener "$key" "$proc" "$pid"); then
            echo "$key $addr $proc $what" >> "$BACKUP_ROOT/2.1.4-stopped.txt"
        else
            failed+="$proc($key) "
        fi
    done < <(listen_violations)
    [[ -z $failed ]] || { DETAIL="khong dung duoc: $failed"; return 2; }
}
