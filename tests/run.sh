#!/usr/bin/env bash
# Kiem tra tinh, chay duoc tren may bat ky co bash (khong can root, khong doi he thong):
#   1. bash -n moi file .sh   2. shellcheck neu co   3. du 28 ham audit_*, moi fix_* co audit_*
#   4. export_csv / compare_csv dung voi detail co dau phay va ngoac kep
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fails=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }

mapfile -t SH < <(find "$ROOT" -name '*.sh' -not -path '*/evidence/*' | sort)
for f in "${SH[@]}"; do bash -n "$f" || bad "bash -n ${f#"$ROOT"/}"; done
ok "bash -n ${#SH[@]} file"

if command -v shellcheck >/dev/null; then
    shellcheck -x -S warning "${SH[@]}" && ok shellcheck || bad shellcheck
else
    echo "skip shellcheck (chua cai)"
fi

# Nap thu vien va ham luat trong subshell, khong chay gi tren he thong.
(
    . "$ROOT/common/lib.sh"; . "$ROOT/common/report.sh"
    for f in "$ROOT"/audit/*.sh "$ROOT"/remediation/*.sh; do . "$f"; done
    n=0 miss=""
    for id in $(rule_ids); do
        n=$((n + 1))
        declare -F "audit_${id//./_}" >/dev/null || miss+="audit_$id "
    done
    [[ $n == 28 && -z $miss ]] || { echo "controls=$n thieu: $miss"; exit 1; }
    for fn in $(declare -F | awk '$3 ~ /^fix_[0-9]/ {print $3}'); do
        declare -F "audit_${fn#fix_}" >/dev/null || { echo "$fn khong co audit"; exit 1; }
        [[ -n $(rule_type "$(tr _ . <<< "${fn#fix_}")") ]] || { echo "$fn khong co trong controls.csv"; exit 1; }
    done
) && ok "28 audit_* khop controls.csv, moi fix_* co audit_*" || bad "ham luat"

(
    . "$ROOT/common/lib.sh"; . "$ROOT/common/report.sh"
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    REPORTS=$tmp
    record 1.5.2 FAIL 'a, b "c"' >/dev/null; record 7.1.1 PASS ok >/dev/null
    export_csv "$tmp/audit-1.csv" >/dev/null
    want='id,level,type,status,detail
1.5.2,L2,Automated,FAIL,"a, b ""c"""
7.1.1,L1,Automated,PASS,"ok"'
    [[ $(cat "$tmp/audit-1.csv") == "$want" ]] || { echo "export_csv sai:"; cat "$tmp/audit-1.csv"; exit 1; }
    RES_ID=() RES_STATUS=() RES_DETAIL=()
    record 1.5.2 PASS 'x,y' >/dev/null; record 7.1.1 PASS ok >/dev/null
    export_csv "$tmp/reaudit-1.csv" >/dev/null
    compare_csv "$tmp/audit-1.csv" "$tmp/reaudit-1.csv" "$tmp/cmp.csv" >/dev/null
    want='id,before,after
1.5.2,FAIL,PASS
7.1.1,PASS,PASS'
    [[ $(cat "$tmp/cmp.csv") == "$want" ]] || { echo "compare_csv sai:"; cat "$tmp/cmp.csv"; exit 1; }
    # latest_csv chi lay ban chay du muc, bo qua ban chay rieng 1 muc (audit-<id>-<run>.csv) du moi hon.
    cp "$tmp/audit-1.csv" "$tmp/audit-20261215-010000.csv"; touch -d '1 hour ago' "$tmp/audit-20261215-010000.csv"
    cp "$tmp/audit-1.csv" "$tmp/audit-7.1.1-20261215-020000.csv"
    [[ $(latest_csv audit) == "$tmp/audit-20261215-010000.csv" ]] || { echo "latest_csv sai: $(latest_csv audit)"; exit 1; }
) && ok "export_csv, compare_csv, latest_csv" || bad "report.sh"

# fix_2_1_4 voi lenh he thong gia: moi port xu ly mot lan, docker-proxy chi dung container
# publish port do (khong dung docker.service), socket UDP khong PID cua WireGuard -> wg-quick@wg0.
(
    . "$ROOT/common/lib.sh"; . "$ROOT/audit/2.1.4.sh"; . "$ROOT/remediation/2.1.4.sh"
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    BACKUP_ROOT=$tmp/bk; log=$tmp/calls; wg_up=1
    listen_violations() { printf '%s\n' '51820/udp 0.0.0.0:51820 kernel ' '51820/udp [::]:51820 kernel ' \
        '6379/tcp 0.0.0.0:6379 docker-proxy 101' '6379/tcp [::]:6379 docker-proxy 102' \
        '25/tcp 0.0.0.0:25 master 201' '25/tcp [::]:25 master 202'; }
    ss() { :; }
    ps() { case $4 in 101|102) echo docker.service ;; 201) echo postfix@-.service ;; esac; }
    wg() { echo "wg0	51820"; }
    ip() { [[ $wg_up == 1 ]]; }
    wg-quick() { echo "wg-quick $*" >> "$log"; }
    systemctl() { echo "systemctl $*" >> "$log"; [[ $* == "stop wg-quick@wg0" ]] && wg_up=0; return 0; }
    docker() { echo "docker $*" >> "$log"; [[ $1 == ps ]] && echo c0ffee; return 0; }
    fix_2_1_4 || { echo "fix_2_1_4 loi: $DETAIL"; exit 1; }
    grep -q 'docker.service' "$log" && { echo "dung nham docker.service"; cat "$log"; exit 1; }
    for want in 'docker ps -q --filter publish=6379/tcp' 'docker stop c0ffee' 'systemctl stop postfix@-.service' \
        'systemctl mask postfix@-.service' 'systemctl stop wg-quick@wg0' 'systemctl mask wg-quick@wg0.service'; do
        [[ $(grep -cxF "$want" "$log") == 1 ]] || { echo "can dung 1 lan: $want"; cat "$log"; exit 1; }
    done
) && ok "fix_2_1_4: moi port 1 lan, docker-proxy -> container, WireGuard -> wg-quick@" || bad "fix_2_1_4"

# listen_violations: bo loopback va port duoc phep; socket kernel khong co users:(...) -> proc=kernel, pid rong.
(
    . "$ROOT/common/lib.sh"; . "$ROOT/audit/2.1.4.sh"
    ALLOWED_LISTEN="22/tcp 68/udp"
    ss() { printf '%s\n' \
        'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*' \
        'udp UNCONN 0 0 172.31.95.36%ens5:68 0.0.0.0:* users:(("systemd-network",pid=554,fd=23))' \
        'tcp LISTEN 0 4096 0.0.0.0:6379 0.0.0.0:* users:(("docker-proxy",pid=14497,fd=7))' \
        'tcp LISTEN 0 4096 127.0.0.1:8081 0.0.0.0:* users:(("docker-proxy",pid=8911,fd=7))' \
        'tcp LISTEN 0 128 172.31.95.36:22 0.0.0.0:* users:(("sshd",pid=5262,fd=3))'; }
    want='51820/udp 0.0.0.0:51820 kernel 
6379/tcp 0.0.0.0:6379 docker-proxy 14497'
    [[ $(listen_violations) == "$want" ]] || { echo "listen_violations sai:"; listen_violations | cat -A; exit 1; }
) && ok "listen_violations: loopback, port duoc phep, socket kernel" || bad "listen_violations"

# journal_tmpfiles_bad: z/Z tren file *.journal xet nhu file (0644 la rong), tren thu muc chi xet g+w/o+w.
(
    . "$ROOT/common/lib.sh"; . "$ROOT/audit/6.1.1.1.4.sh"
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    printf '%s\n' 'z /var/log/journal/%m/*.journal 0644 root systemd-journal - -' \
        'z /var/log/journal/%m 2755 root systemd-journal - -' \
        'z /var/log/journal/%m/system.journal 0640 root systemd-journal - -' \
        'Z /run/log/journal/%m ~2750 root systemd-journal - -' > "$tmp/x.conf"
    got=$(TMPFILES_DIR=$tmp journal_tmpfiles_bad | sed "s#^$tmp/##")
    want='x.conf:1: z /var/log/journal/%m/*.journal 0644 root systemd-journal - -'
    [[ $got == "$want" ]] || { echo "journal_tmpfiles_bad sai: $got"; exit 1; }
) && ok "journal_tmpfiles_bad: z tren *.journal" || bad "journal_tmpfiles_bad"

echo "----"; (( fails == 0 )) && echo "TAT CA DAT" || { echo "$fails loi"; exit 1; }
