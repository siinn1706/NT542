#!/usr/bin/env bash
# Chay tren CONTROLLER bang user ubuntu (tu goi sudo khi can).
#   setup.sh controller        PKI (CA, cert server, cert client cho victim) + rsyslog receiver mTLS
#   setup.sh victim [--demo]   dua cert sang victim, goi nen, Docker + cis-nginx, rule UFW (chua bat)
#   setup.sh all [--demo]      controller roi victim
# Phan tren victim chay qua `ssh victim sudo bash ~/cis/playbooks/setup.sh _victim_root`.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "$HERE/../common/lib.sh"
load_config
PKI=/etc/cis-log-pki
TLS=/etc/rsyslog-tls

# Cho phep rsyslog (bi AppArmor gioi han) doc thu muc cert. Tham so: ten cac file cert/key.
apparmor_rsyslog() {
    local f=/etc/apparmor.d/local/usr.sbin.rsyslogd n
    mkdir -p "${f%/*}"
    touch "$f"
    sed -i '/# BEGIN CIS TLS/,/# END CIS TLS/d' "$f"
    { echo "# BEGIN CIS TLS"; echo "$TLS/ r,"; for n in "$@"; do echo "$TLS/$n r,"; done; echo "# END CIS TLS"; } >> "$f"
    [[ ! -f /etc/apparmor.d/usr.sbin.rsyslogd ]] || apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd
}

# Ky cert NAME (CN va SAN DNS = NAME, SAN IP = IP) bang CA, EKU = serverAuth|clientAuth. Bo qua neu da co.
issue_cert() {
    local name=$1 ip=$2 eku=$3 out=$4
    [[ -f $out.crt ]] && return 0
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$out.key" 2>/dev/null
    openssl req -new -sha256 -key "$out.key" -subj "/CN=$name" -out "$out.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=%s\nsubjectAltName=DNS:%s,IP:%s\n' \
        "$eku" "$name" "$ip" > "$out.ext"
    openssl x509 -req -sha256 -in "$out.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial \
        -days 365 -extfile "$out.ext" -out "$out.crt" 2>/dev/null
    chmod 600 "$out.key"
}

# Phan root tren controller: PKI + receiver (thay setup_pki, setup_logging).
controller_root() {
    local conf=/etc/rsyslog.d/60-cis-tls-receiver.conf f
    [[ -n ${CONTROLLER_IP:-} && -n ${VICTIM_IP:-} ]] || die "thieu IP trong hosts.env"
    ip -4 -o addr | grep -q "inet $CONTROLLER_IP/" || die "setup.sh controller phai chay tren controller"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q openssl rsyslog rsyslog-gnutls >/dev/null
    install -d -m 700 "$PKI" "$PKI/clients"
    if [[ ! -f $PKI/ca.crt ]]; then
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$PKI/ca.key" 2>/dev/null
        chmod 600 "$PKI/ca.key"
        openssl req -x509 -new -sha256 -key "$PKI/ca.key" -days 3650 -subj "/CN=CIS-Lab-Logging-CA" \
            -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$PKI/ca.crt"
    fi
    issue_cert "$CONTROLLER_NAME" "$CONTROLLER_IP" serverAuth "$PKI/server"
    # Lab: khoa client sinh tren controller roi chuyen qua SSH, gon hon CSR tu victim gui ve ky.
    issue_cert "$VICTIM_NAME" "$VICTIM_IP" clientAuth "$PKI/clients/victim"
    openssl verify -CAfile "$PKI/ca.crt" -purpose sslserver -verify_hostname "$CONTROLLER_NAME" "$PKI/server.crt"
    openssl verify -CAfile "$PKI/ca.crt" -purpose sslclient "$PKI/clients/victim.crt"

    install -d -o root -g syslog -m 750 "$TLS"
    install -o root -g syslog -m 644 "$PKI/ca.crt" "$PKI/server.crt" "$TLS/"
    install -o root -g syslog -m 640 "$PKI/server.key" "$TLS/"
    apparmor_rsyslog ca.crt server.crt server.key
    install -d -o syslog -g adm -m 750 /var/log/cis-remote

    backup "$conf"
    sed -e "s/__CONTROLLER_IP__/$CONTROLLER_IP/; s/__TLS_PORT__/$TLS_PORT/; s/__VICTIM_NAME__/$VICTIM_NAME/" \
        "$ROOT/files/rsyslog-receiver.conf" > "$conf"
    if ! rsyslogd -N1 >/dev/null 2>&1; then
        restore_rule; systemctl restart rsyslog; die "cau hinh receiver loi, da khoi phuc"
    fi
    systemctl enable rsyslog >/dev/null 2>&1; systemctl restart rsyslog
    for f in 1 2 3 4 5; do
        ss -Hltn "sport = :$TLS_PORT" | grep -q "$CONTROLLER_IP:$TLS_PORT" && { echo "Receiver nghe $CONTROLLER_IP:$TLS_PORT"; return 0; }
        sleep 2
    done
    die "receiver khong nghe cong $TLS_PORT"
}

# Phan root tren victim (thay setup_victim, setup_application, setup_firewall).
victim_root() {
    local demo=${1:-} f=/etc/cis-nginx/default.conf changed=0 i code
    . /etc/os-release
    [[ $VERSION_ID == 24.04 ]] || die "victim phai la Ubuntu 24.04"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -q openssh-server ufw auditd ca-certificates openssl rsyslog rsyslog-gnutls docker.io >/dev/null

    # Cert client (da duoc controller chep vao $TLS): dat quyen, kiem cert khop khoa.
    chown -R root:syslog "$TLS" && chmod 750 "$TLS" && chmod 644 "$TLS"/*.crt && chmod 640 "$TLS/victim.key"
    openssl verify -CAfile "$TLS/ca.crt" -purpose sslclient "$TLS/victim.crt"
    [[ $(openssl x509 -in "$TLS/victim.crt" -pubkey -noout) == "$(openssl pkey -in "$TLS/victim.key" -pubout)" ]] ||
        die "cert va khoa victim khong khop"
    apparmor_rsyslog ca.crt victim.crt victim.key

    # Docker: "ip-forward": false de Docker khong bat lai net.ipv4.ip_forward (CIS 3.3.1.x).
    docker_ipforward_off || die "$DETAIL"
    systemctl enable --now docker >/dev/null 2>&1

    # cis-nginx: host network, nghe 127.0.0.1:8080, log ra journald.
    install -d -m 755 /etc/cis-nginx
    cmp -s "$ROOT/files/nginx.conf" "$f" || { install -m 644 "$ROOT/files/nginx.conf" "$f"; changed=1; }
    if ! docker inspect cis-nginx >/dev/null 2>&1; then
        docker run -d --name cis-nginx --network host --restart unless-stopped \
            --log-driver journald --log-opt tag=cis-nginx \
            --mount "type=bind,source=$f,target=/etc/nginx/conf.d/default.conf,readonly" nginx:stable-alpine >/dev/null
    elif [[ $changed == 1 ]]; then docker restart cis-nginx >/dev/null
    else docker start cis-nginx >/dev/null
    fi
    for i in 1 2 3 4 5; do
        code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/ || true)
        [[ $code == 200 ]] && break; sleep 3
    done
    [[ $code == 200 ]] || die "cis-nginx khong tra 200"

    # Rule UFW nen, chua bat. Viec bat va chan chieu ra thuoc CIS 4.1.4.
    # shellcheck source=../remediation/4-firewall.sh
    . "$ROOT/remediation/4-firewall.sh"
    ufw_base_rules "$(dns_servers)" || die "them rule UFW loi"
    ufw status verbose | head -n3

    if [[ $demo == --demo ]]; then
        apt-get install -y -q docker-compose-v2 >/dev/null
        # Thu muc 700 chan user khac tren host; file 644 de user mysql/www-data trong container doc duoc.
        install -d -m 700 /etc/cis-demo
        for i in db_root db_user; do
            [[ -s /etc/cis-demo/$i.pw ]] || (umask 022; openssl rand -hex 24 > "/etc/cis-demo/$i.pw")
        done
        docker compose -p cis-demo -f "$ROOT/files/demo-compose.yml" up -d
    fi
    echo "setup victim OK"
}

cmd_controller() { sudo bash "$HERE/setup.sh" _controller_root; }

# Dong bo repo sang victim, chep cert client, roi chay phan root tren victim.
cmd_victim() {
    tar -C "$ROOT/.." --exclude=cis/reports -cf - "$(basename "$ROOT")" | ssh victim 'tar -xf - -C ~'
    sudo tar -C "$PKI" -cf - ca.crt -C "$PKI/clients" victim.crt victim.key |
        ssh victim "sudo install -d -m 750 $TLS && sudo tar -xf - -C $TLS --no-same-owner"
    ssh victim "sudo bash ~/$(basename "$ROOT")/playbooks/setup.sh _victim_root ${1:-}"
}

case ${1:-} in
    controller) cmd_controller ;;
    victim) cmd_victim "${2:-}" ;;
    all) cmd_controller; cmd_victim "${2:-}" ;;
    _controller_root) need_root; controller_root ;;
    _victim_root) need_root; victim_root "${2:-}" ;;
    *) sed -n '2,6p' "$0"; exit 2 ;;
esac
