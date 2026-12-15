# shellcheck shell=bash
# Thu vien dung chung: ghi ket qua, chay luat, sao luu, hen gio khoi phuc, phe duyet.
# Duoc source boi playbooks/*.sh. Khong chay truc tiep.
#
# Quy uoc ham luat: audit_<id> / fix_<id> voi dau cham doi thanh gach duoi
# (1.1.1.1 -> audit_1_1_1_1). Ham dat bien DETAIL (mot cau ngan) va tra:
#   0 = PASS (audit) / da sua xong (fix), 1 = FAIL, khac = ERROR.

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTROLS="$ROOT/common/controls.csv"
REPORTS="$ROOT/reports"
RUN_ID="${RUN_ID:-$(date +%Y%m%d-%H%M%S)}"
BACKUP_ROOT="/var/backups/cis/$RUN_ID"
DETAIL=""

# Ket qua cua lan chay: 3 mang song song (id, status, detail).
RES_ID=() RES_STATUS=() RES_DETAIL=()
# File da sao luu trong luat dang chay, de khoi phuc khi sua Manual that bai.
BK_FILES=()

# Nap config.env (cau hinh) va hosts.env (IP do infra.sh sinh) neu co.
load_config() {
    local f
    set -a
    for f in "$ROOT/config.env" "$ROOT/hosts.env"; do
        # Bo \r de file soan tren Windows (CRLF) van nap dung.
        # shellcheck disable=SC1090
        [[ -f "$f" ]] && . <(tr -d '\r' < "$f")
    done
    set +a
    : "${SSH_PORT:=22}" "${TLS_PORT:=6514}" "${TMOUT_VALUE:=900}"
    : "${ALLOWED_LISTEN:=22/tcp 68/udp}" "${CONTROLLER_NAME:=cis-controller}"
    : "${VICTIM_NAME:=cis-victim}"
    : "${JOURNAL_POLICY:=SystemMaxUse=1G SystemKeepFree=500M RuntimeMaxUse=200M RuntimeKeepFree=50M MaxFileSec=1month}"
}

die() { echo "ERROR: $*" >&2; exit 2; }
need_root() { [[ $EUID -eq 0 ]] || die "can chay bang root (sudo)"; }

# ---------- Ghi va tong hop ket qua ----------

record() {
    local id=$1 st=$2 detail=${3:-} color
    RES_ID+=("$id") RES_STATUS+=("$st") RES_DETAIL+=("$detail")
    case $st in
        PASS|FIXED) color=32 ;; SKIP) color=36 ;; FAIL) color=31 ;; *) color=33 ;;
    esac
    printf '\e[%sm%-6s\e[0m %-10s %s\n' "$color" "$st" "$id" "$detail"
}

# Danh sach id trong controls.csv, loc theo type (Automated|Manual) neu co.
rule_ids() {
    awk -F, -v t="${1:-}" 'NR > 1 && (t == "" || $3 == t) {print $1}' "$CONTROLS"
}

rule_type() { awk -F, -v id="$1" 'NR > 1 && $1 == id {print $3}' "$CONTROLS"; }

# Goi ham PREFIX_<id> trong shell hien tai (de giu DETAIL). Tra ma cua ham, 127 neu thieu.
call_rule() {
    local fn="${1}_${2//./_}"
    DETAIL=""
    declare -F "$fn" >/dev/null || { DETAIL="missing $fn"; return 127; }
    "$fn"
}

# Chay audit cho tung id va ghi PASS/FAIL/ERROR.
run_rules() {
    local prefix=$1 id rc; shift
    for id in "$@"; do
        call_rule "$prefix" "$id"; rc=$?
        case $rc in
            0) record "$id" PASS "$DETAIL" ;;
            1) record "$id" FAIL "$DETAIL" ;;
            *) record "$id" ERROR "${DETAIL:-rc=$rc}" ;;
        esac
    done
}

# In tong so theo status va ti le PASS tren tong so muc.
# Tra 0 neu khong co FAIL/ERROR, 1 neu co FAIL, 2 neu co ERROR.
summary() {
    local total=${#RES_STATUS[@]} s line="" n pass=0 fail=0 err=0
    for s in PASS FIXED SKIP FAIL ERROR; do
        n=$(printf '%s\n' "${RES_STATUS[@]}" | grep -cx "$s")
        (( n > 0 )) && line+="$s=$n "
        case $s in PASS|FIXED) pass=$((pass + n)) ;; FAIL) fail=$n ;; ERROR) err=$n ;; esac
    done
    echo "----"
    echo "Tong: $total muc | ${line}| dat: $pass/$total"
    (( err > 0 )) && return 2
    (( fail > 0 )) && return 1
    return 0
}

# ---------- Sao luu va khoi phuc ----------

# Chep FILE (file hoac thu muc) vao /var/backups/cis/<run>/ giu nguyen duong dan.
# File chua ton tai thi ghi lai de khi khoi phuc se xoa file moi tao.
backup() {
    local f
    install -d -m 700 "$BACKUP_ROOT"
    for f in "$@"; do
        BK_FILES+=("$f")
        [[ -e "$BACKUP_ROOT$f" || -e "$BACKUP_ROOT$f.absent" ]] && continue
        if [[ -e "$f" ]]; then
            cp -a --parents "$f" "$BACKUP_ROOT/"
        else
            mkdir -p "$BACKUP_ROOT$(dirname "$f")" && : > "$BACKUP_ROOT$f.absent"
        fi
    done
}

# Khoi phuc cac file da sao luu trong luat hien tai (dung khi sua Manual khong dat).
restore_rule() {
    local f
    for f in "${BK_FILES[@]}"; do
        if [[ -e "$BACKUP_ROOT$f.absent" ]]; then
            rm -rf "$f"
        elif [[ -e "$BACKUP_ROOT$f" ]]; then
            rm -rf "$f" && cp -a "$BACKUP_ROOT$f" "$f"
        fi
    done
}

# Comment cac dong khop regex ERE trong FILE bang tien to "# CIS: " (co sao luu).
comment_lines() {
    local re=$1 f=$2
    grep -Eq "$re" "$f" 2>/dev/null || return 0
    backup "$f"
    sed -Ei "\\%$re% s/^/# CIS: /" "$f"
}

# ---------- Hen gio tu khoi phuc (UFW, SSH) ----------

# Sau 5 phut tu chay CMD neu chua `cis.sh confirm`. Tu choi neu da co hen gio cung ten.
arm_rollback() {
    local unit="cis-rollback-$1" cmd=$2
    if systemctl is-active --quiet "$unit.timer" 2>/dev/null; then
        DETAIL="$unit.timer dang cho, chay cis.sh confirm truoc"; return 2
    fi
    systemctl reset-failed "$unit.service" "$unit.timer" >/dev/null 2>&1
    systemd-run --quiet --unit="$unit" --on-active=5min /bin/bash -c "$cmd" ||
        { DETAIL="khong dat duoc hen gio $unit"; return 2; }
}

pending_rollbacks() {
    systemctl list-units --type=timer --state=active --plain --no-legend 'cis-rollback-*' 2>/dev/null |
        awk '{print $1}'
}

cancel_rollback() {
    local t
    for t in $(pending_rollbacks); do
        systemctl stop "$t" && echo "Da huy $t"
    done
}

# ---------- Khac ----------

# Tra 1 va DETAIL=not_approved neu bien phe duyet VAR chua la true.
need_approval() {
    [[ "${!1:-false}" == true ]] && return 0
    DETAIL="not_approved ($1)"; return 1
}

# IP private cua may nay tren duong toi controller (truong src cua route).
my_ip() {
    local ip=""
    [[ -n "${CONTROLLER_IP:-}" ]] &&
        ip=$(ip -4 route get "$CONTROLLER_IP" 2>/dev/null |
            awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
    echo "${ip:-${VICTIM_IP:-}}"
}

# File bang chung cho muc Manual: reports/evidence-<run>/<id>.txt, quyen 600.
evfile() {
    local d="$REPORTS/evidence-$RUN_ID"
    install -d -m 700 "$d"
    echo "$d/$1.txt"
}

# ---------- Ham kiem dung chung cho audit ----------

# Module MOD "khong dung duoc" theo CIS: khong co trong kernel/fs (builtin cung tinh la dat),
# hoac khong nap + co "blacklist MOD" + dong "install MOD" cuoi cung la /bin/false hoac /bin/true.
mod_off() {
    local m=$1 kdir cfg inst
    kdir=$(readlink -e "/usr/lib/modules/$(uname -r)/kernel/fs" || readlink -e "/lib/modules/$(uname -r)/kernel/fs")
    if [[ -z $kdir ]] || ! find "$kdir" -name "$m.ko*" 2>/dev/null | grep -q .; then
        DETAIL="$m khong co dang module"; return 0
    fi
    if lsmod | awk 'NR > 1 {print $1}' | grep -qx "$m"; then
        DETAIL="$m dang nap"; return 1
    fi
    cfg=$(modprobe --showconfig 2>/dev/null)
    grep -Eqx "blacklist[[:space:]]+$m" <<< "$cfg" || { DETAIL="$m chua blacklist"; return 1; }
    inst=$(grep -E "^install[[:space:]]+$m[[:space:]]" <<< "$cfg" | tail -n1)
    [[ $inst =~ ^install[[:space:]]+$m[[:space:]]+(/usr)?/bin/(false|true)$ ]] ||
        { DETAIL="$m thieu install /bin/false"; return 1; }
    DETAIL="$m da tat"; return 0
}

# In "file<TAB>key<TAB>value" cho moi dong sysctl theo dung thu tu nap:
# cac file cua systemd-sysctl, roi /etc/sysctl.conf, roi file IPT_SYSCTL cua UFW.
sysctl_entries() {
    local ufwf=/etc/ufw/sysctl.conf
    [[ -f /etc/default/ufw ]] &&
        ufwf=$(. /etc/default/ufw 2>/dev/null; echo "${IPT_SYSCTL:-$ufwf}")
    {
        /usr/lib/systemd/systemd-sysctl --cat-config 2>/dev/null
        echo "# /etc/sysctl.conf"; cat /etc/sysctl.conf 2>/dev/null
        echo "# $ufwf"; cat "$ufwf" 2>/dev/null
    } | awk '
        /^# \// {file = $2; next}
        /^[[:space:]]*[#;]/ || !/=/ {next}
        {
            k = $0; sub(/=.*/, "", k); gsub(/[[:space:]]/, "", k); sub(/^-/, "", k); gsub(/\//, ".", k)
            v = $0; sub(/^[^=]*=/, "", v); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            print file "\t" k "\t" v
        }'
}

# Sysctl KEY: gia tri dang chay = VAL, gia tri luu cuoi cung = VAL, khong file /etc nao dat khac.
sysctl_ok() {
    local key=$1 want=$2 run entries last bad
    run=$(sysctl -n "$key" 2>/dev/null) || { DETAIL="khong doc duoc $key"; return 2; }
    entries=$(sysctl_entries | awk -F'\t' -v k="$key" '$2 == k')
    last=$(tail -n1 <<< "$entries" | cut -f3)
    bad=$(awk -F'\t' -v w="$want" '$3 != w && $1 ~ /^\/etc\// {print $1 "=" $3}' <<< "$entries" | sort -u | paste -sd' ')
    if [[ $run != "$want" ]]; then DETAIL="$key=$run dang chay"; return 1; fi
    if [[ -z $entries ]]; then DETAIL="$key chua luu trong file nao"; return 1; fi
    if [[ $last != "$want" ]]; then DETAIL="$key luu cuoi cung = $last"; return 1; fi
    if [[ -n $bad ]]; then DETAIL="$key dat sai o: $bad"; return 1; fi
    DETAIL="$key=$want"; return 0
}

# FILE thuoc root:root va quyen khong rong hon MAX (vd 644).
perm_ok() {
    local f=$1 max=$2 o g m
    read -r o g m < <(stat -Lc '%U %G %a' "$f") || { DETAIL="khong doc duoc $f"; return 2; }
    DETAIL="$f $o:$g $m"
    [[ $o == root && $g == root ]] && (( (8#$m & ~8#$max) == 0 ))
}

pkg_ok() {
    [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == "install ok installed" ]] &&
        { DETAIL="$1 da cai"; return 0; }
    DETAIL="$1 chua cai"; return 1
}

# ---------- Ham sua dung chung cho remediation ----------

# Tat module MOD: go neu dang nap (tru khi dang dung), ghi install /bin/false + blacklist vao FILE.
mod_disable() {
    local m=$1 f=$2 refs
    if lsmod | awk 'NR > 1 {print $1}' | grep -qx "$m"; then
        refs=$(awk -v m="$m" '$1 == m {print $3}' /proc/modules)
        # findmnt -t tra 0 ca khi khong co mount nao, nen xet output chu khong xet ma thoat.
        if [[ ${refs:-0} != 0 || -n $(findmnt -nt "$m" 2>/dev/null) ]]; then
            DETAIL="$m dang duoc dung, can xu ly tay"; return 2
        fi
        modprobe -r "$m" || { DETAIL="khong go duoc $m"; return 2; }
    fi
    backup "$f"
    grep -qx "install $m /bin/false" "$f" 2>/dev/null || echo "install $m /bin/false" >> "$f"
    grep -qx "blacklist $m" "$f" 2>/dev/null || echo "blacklist $m" >> "$f"
    chmod 644 "$f"
}

# Dat KEY=VAL ben vung theo remediation CIS: comment dong dat sai KEY (hoac khoa lien ket
# LINKED, vi ip_forward va conf.all.forwarding la mot) trong cac file /etc, ghi KEY vao
# /etc/sysctl.d/60-<fs|ipv4>_sysctl.conf (ten file nhu vi du CIS), roi `sysctl --system`.
# File vendor ngoai /etc dat sai -> ERROR, vi khong sua file cua goi.
sysctl_set() {
    local key=$1 val=$2 linked=${3:-} k f vendor conf
    conf=/etc/sysctl.d/60-${key%%.*}_sysctl.conf
    [[ $key == net.ipv4.* ]] && conf=/etc/sysctl.d/60-ipv4_sysctl.conf
    for k in "$key" $linked; do
        vendor=$(sysctl_entries | awk -F'\t' -v k="$k" -v v="$val" '$2 == k && $3 != v && $1 !~ /^\/etc\// {print $1}' | sort -u)
        [[ -z $vendor ]] || { DETAIL="file vendor dat sai $k: $vendor"; return 2; }
        for f in $(sysctl_entries | awk -F'\t' -v k="$k" -v v="$val" '$2 == k && $3 != v {print $1}' | sort -u); do
            # Khoa co the viet bang dau / thay cho dau cham.
            comment_lines "^[[:space:]]*-?${k//./[./]}[[:space:]]*=" "$(readlink -f "$f")"
        done
    done
    backup "$conf"
    touch "$conf"
    sed -i "/^[[:space:]]*${key//./\\.}[[:space:]]*=/d" "$conf"
    echo "$key = $val" >> "$conf"
    sysctl --system >/dev/null 2>&1 || sysctl -qw "$key=$val" || { DETAIL="sysctl loi"; return 2; }
}

# Lenh remediation CIS cho file tai khoan (7.1.1-7.1.3): chmod u-x,go-wx; chown root:root.
# Quyen cu ghi vao $BACKUP_ROOT/perms.txt de tra lai bang tay neu can.
fix_account_file() {
    install -d -m 700 "$BACKUP_ROOT" && stat -c '%a %U %G %n' "$1" >> "$BACKUP_ROOT/perms.txt"
    chmod u-x,go-wx "$1" && chown root:root "$1"
}

# Docker tu bat lai ip_forward khi khoi dong neu khong co "ip-forward": false.
# Gop khoa nay (va log-driver journald) vao daemon.json, giu cac khoa co san.
docker_ipforward_off() {
    local f=/etc/docker/daemon.json
    command -v dockerd >/dev/null || return 0
    backup "$f"
    python3 - "$f" <<'PY' && return 0
import json, os, sys
p = sys.argv[1]
d = json.load(open(p)) if os.path.exists(p) and open(p).read().strip() else {}
if d.get("ip-forward") is False and d.get("log-driver") == "journald":
    sys.exit(0)
d["ip-forward"] = False
d.setdefault("log-driver", "journald")
os.makedirs(os.path.dirname(p), exist_ok=True)
json.dump(d, open(p, "w"), indent=2)
sys.exit(3)
PY
    [[ $? == 3 ]] || { DETAIL="khong ghi duoc $f"; return 2; }
    systemctl restart docker
}
