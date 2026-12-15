#!/usr/bin/env bash
# Chay tren CONTROLLER (user ubuntu). Kiem ung dung va duong log truoc/sau khi hardening.
#   verify.sh initial   truoc audit
#   verify.sh final     sau reaudit, them kiem log marker toi duoc controller
# Xuat reports/verify-<mode>-<run>.csv (check,status,detail). Thay verify_application + demo-verify.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "$HERE/../common/lib.sh"
# shellcheck source=../common/report.sh
. "$HERE/../common/report.sh"
load_config
MODE=${1:-}
[[ $MODE == initial || $MODE == final ]] || { sed -n '2,5p' "$0"; exit 2; }
MARK="cis-verify-$(openssl rand -hex 8)"

# Lenh tren victim qua ket noi SSH MOI (khong dung lai ket noi cu) de chac SSH con vao duoc.
vrun() { ssh -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -o ConnectTimeout=10 victim "$@"; }

# check TEN LENH...: chay lenh, PASS neu ma 0; DETAIL lay dong output cuoi.
check() {
    local name=$1 out; shift
    if out=$("$@" 2>&1); then record "$name" PASS "$(tail -n1 <<< "$out")"
    else record "$name" FAIL "$(tail -n1 <<< "$out")"; fi
}

# Thu lai toi N lan, moi lan cach 2 giay (log can thoi gian di qua journald/rsyslog).
retry() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 2; done; return 1; }

ssh_sudo() {
    local src
    src=$(vrun 'sudo -n true && echo $SSH_CONNECTION' | awk '{print $1}') || { echo "SSH/sudo loi"; return 1; }
    echo "nguon SSH $src"; [[ $src == "$CONTROLLER_IP" ]]
}

services() { vrun 'systemctl is-active docker rsyslog' | paste -sd' ' | tee /dev/stderr | grep -qx 'active active'; } 2>&1

nginx_container() {
    local s
    s=$(vrun "sudo docker inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{.HostConfig.NetworkMode}} {{.HostConfig.LogConfig.Type}}' cis-nginx")
    echo "$s"; [[ $s == "true unless-stopped host journald" ]]
}

# Cong PORT tren victim chi nghe tren 127.0.0.1.
loopback_only() {
    local a
    a=$(vrun "ss -Hltn 'sport = :$1'" | awk '{print $4}' | sort -u | paste -sd' ')
    echo "${a:-khong nghe}"; [[ $a == "127.0.0.1:$1" ]]
}

http_ok() {
    local body
    body=$(vrun "curl -fsS 'http://127.0.0.1:8080/?cis_test=$MARK'") || { echo "HTTP loi"; return 1; }
    grep -q 'Welcome to nginx' <<< "$body" && echo "HTTP 200, dung noi dung"
}

internet() { vrun 'sudo docker exec cis-nginx wget -q -T 15 -O /dev/null https://example.com/' && echo "container ra Internet duoc"; }

nginx_journal() { vrun "sudo journalctl -t cis-nginx -n 300 --no-pager -o cat | grep -q '$MARK'" && echo "co log nginx trong journald"; }

mtls() {
    vrun "timeout 15 sudo openssl s_client -connect $CONTROLLER_IP:$TLS_PORT -CAfile /etc/rsyslog-tls/ca.crt \
        -cert /etc/rsyslog-tls/victim.crt -key /etc/rsyslog-tls/victim.key -verify_hostname $CONTROLLER_NAME \
        -verify_return_error -brief </dev/null 2>&1" | grep -m1 'Verification: OK'
}

receiver() {
    systemctl is-active --quiet rsyslog || { echo "rsyslog controller khong active"; return 1; }
    ss -Hltn "sport = :$TLS_PORT" | grep -q "$CONTROLLER_IP:$TLS_PORT" || { echo "khong nghe $CONTROLLER_IP:$TLS_PORT"; return 1; }
    echo "receiver nghe $CONTROLLER_IP:$TLS_PORT"
}

marker_delivered() { sudo grep -qF "$MARK-log" /var/log/cis-remote/nginx.log && echo "marker $MARK-log da toi controller"; }

demo_http() { [[ $(vrun "curl -sL -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/") == 200 ]] && echo "WordPress HTTP 200"; }

check ssh_sudo ssh_sudo
check services services
check nginx_container nginx_container
check nginx_loopback loopback_only 8080
check nginx_http http_ok
check container_internet internet
check nginx_journald retry 10 nginx_journal
check mtls_handshake mtls
check receiver receiver
if [[ $MODE == final ]]; then
    vrun "logger -t cis-verify '$MARK-log'"
    check remote_log retry 15 marker_delivered
fi
if vrun 'sudo docker inspect cis-wordpress' >/dev/null 2>&1; then
    check wordpress_loopback loopback_only 8081
    check mariadb_loopback loopback_only 13306
    check wordpress_http demo_http
fi
summary; rc=$?
export_checks "$REPORTS/verify-$MODE-$RUN_ID.csv"
exit "$rc"
