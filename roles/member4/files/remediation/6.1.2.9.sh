#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 6.1.2.9 - Gui log ve may chu log tap trung qua TLS (rsyslog)
# Y nghia: neu attacker chiem may Victim va xoa log cuc bo, ban sao log van con o
# may chu log (Controller). Dung TLS 2 chieu (mutual TLS) de:
#   - ma hoa log tren duong truyen (khong bi nghe len)
#   - Victim xac thuc dung may chu log (StreamDriverAuthMode=x509/name + PermittedPeers)
#   - may chu log xac thuc Victim bang chung chi client (victim.crt/victim.key)
# Chung chi do PKI noi bo cua do an cap (playbooks/setup_pki.yml), dat o /etc/rsyslog-tls.
# Vi thay doi anh huong toi luong log, bat buoc CIS_TLS_APPROVED=true moi chay.
# Cac buoc: kiem tra tham so -> kiem tra goi/chung chi/quyen file -> backup ->
# ghi file /etc/rsyslog.d/60-cis-tls-forward.conf -> rsyslogd -N1 kiem tra cu phap ->
# restart dich vu -> thu bat tay TLS bang openssl s_client -> in trang thai.
# Loi o bat ky buoc nao sau khi ghi file -> trap rollback khoi phuc cau hinh cu.
# exit 0 = cau hinh xong, 1 = bat tay that bai (khi bat buoc), 2 = loi/khong du dieu kien
# =============================================================================

# Che do an toan: loi la dung (va kich hoat rollback khi da dat trap)
set -euo pipefail
export LC_ALL=C

# File cau hinh rsyslog ma rule nay quan ly va thu muc chua chung chi TLS
CONFIG="/etc/rsyslog.d/60-cis-tls-forward.conf"
TLS_DIR="/etc/rsyslog-tls"

# Tham so truyen tu Ansible (defaults member4):
#   TARGET : dia chi may chu log (Controller)
#   PORT   : cong syslog-over-TLS chuan 6514
#   PEER   : ten (CN/SAN) phai co trong chung chi cua may chu log
#   APPROVED: co phe duyet (member4_tls_approved)
#   HANDSHAKE_TIMEOUT: so giay cho khi thu bat tay TLS
TARGET="${CIS_TLS_TARGET:-}"
PORT="${CIS_TLS_PORT:-6514}"
PEER="${CIS_TLS_PEER:-}"
APPROVED="${CIS_TLS_APPROVED:-false}"
HANDSHAKE_TIMEOUT="${CIS_TLS_HANDSHAKE_TIMEOUT:-5}"

# fail: in loi ra stderr va thoat ma 2
fail() {
    echo "ERROR: $*" >&2
    exit 2
}

# Check privileges
[[ "$EUID" -eq 0 ]] ||
    fail "Root privileges required"

# Require explicit approval
[[ "$APPROVED" == "true" ]] ||
    fail "TLS forwarding is not approved"

# Kiem tra tham so bang regex de tranh chen ky tu la vao file cau hinh (injection)
# Validate parameters
[[ "$TARGET" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] ||
    fail "Invalid remote log server"

[[ "$PEER" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] ||
    fail "Invalid permitted peer"

[[ "$PORT" =~ ^[0-9]{1,5}$ ]] ||
    fail "Invalid port"

(( 10#$PORT >= 1 && 10#$PORT <= 65535 )) ||
    fail "Port out of range"

[[ "$HANDSHAKE_TIMEOUT" =~ ^[0-9]+$ ]] && (( 10#$HANDSHAKE_TIMEOUT >= 1 )) ||
    fail "Invalid handshake timeout"

# Can goi rsyslog + rsyslog-gnutls (6.1.2.1 / 6.1.2.8), lenh rsyslogd, openssl, systemctl
# Check required packages and binaries
for pkg in rsyslog rsyslog-gnutls; do
    pkg_status="$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true)"
    [[ "$pkg_status" == "install ok installed" ]] ||
        fail "$pkg is not installed"
done

RSYSLOGD_BIN="$(command -v rsyslogd 2>/dev/null || echo /usr/sbin/rsyslogd)"
[[ -x "$RSYSLOGD_BIN" ]] ||
    fail "rsyslogd binary not found"

command -v openssl >/dev/null 2>&1 ||
    fail "OpenSSL is not installed"

command -v systemctl >/dev/null 2>&1 ||
    fail "systemctl is not available"

# Thu muc TLS va 3 file ca.crt, victim.crt, victim.key phai ton tai, khong phai symlink
# (tranh bi tro sang file khac)
# Check TLS directory and required certificates (no symlinks, strict key permissions)
[[ ! -L "$TLS_DIR" && -d "$TLS_DIR" ]] ||
    fail "TLS directory missing or unsafe: $TLS_DIR"

for file in ca.crt victim.crt victim.key; do
    [[ ! -L "$TLS_DIR/$file" && -f "$TLS_DIR/$file" && -r "$TLS_DIR/$file" ]] ||
        fail "Missing, symlinked, or unreadable TLS file: $file"
done

# Khoa rieng: khong cho group ghi/thuc thi va other bat ky quyen nao (mask 0037)
key_mode="$(stat -c '%a' "$TLS_DIR/victim.key")"
[[ "$key_mode" =~ ^[0-7]{3,4}$ ]] ||
    fail "Unable to inspect victim.key permissions"
(( (8#$key_mode & 8#0037) == 0 )) ||
    fail "Unsafe permissions on victim.key ($key_mode); expected no group write/exec or world access"

# Ubuntu chay rsyslog duoi user 'syslog' (PrivDropToUser) sau khi khoi dong ->
# user syslog phai vao duoc thu muc TLS va doc duoc khoa rieng, neu khong TLS se loi luc chay
if grep -Eq '^[[:space:]]*\$PrivDropToUser[[:space:]]+syslog([[:space:]]|$)' /etc/rsyslog.conf 2>/dev/null &&
   id -u syslog >/dev/null 2>&1; then
    dir_mode="$(stat -c '%a' "$TLS_DIR")"
    dir_owner="$(stat -c '%U' "$TLS_DIR")"
    dir_group="$(stat -c '%G' "$TLS_DIR")"
    if ! { [[ "$dir_owner" == "syslog" ]] && (( (8#$dir_mode & 8#0500) == 8#0500 )); } &&
       ! { [[ "$dir_group" == "syslog" ]] && (( (8#$dir_mode & 8#0050) == 8#0050 )); } &&
       ! (( (8#$dir_mode & 8#0005) == 8#0005 )); then
        fail "TLS directory $TLS_DIR is not traversable by syslog"
    fi

    key_owner="$(stat -c '%U' "$TLS_DIR/victim.key")"
    key_group="$(stat -c '%G' "$TLS_DIR/victim.key")"
    if ! { [[ "$key_owner" == "syslog" ]] && (( (8#$key_mode & 8#0400) != 0 )); } &&
       ! { [[ "$key_group" == "syslog" ]] && (( (8#$key_mode & 8#0040) != 0 )); }; then
        fail "victim.key is not readable by syslog ($key_owner:$key_group $key_mode)"
    fi
fi

# Chung chi client phai do CA tin cay ky va dung muc dich client (sslclient)
openssl verify \
    -purpose sslclient \
    -CAfile "$TLS_DIR/ca.crt" \
    "$TLS_DIR/victim.crt" >/dev/null ||
    fail "Client certificate verification failed"

# Khoa cong trong chung chi phai khop voi khoa rieng (dung cap khoa)
cert_pub="$(openssl x509 -in "$TLS_DIR/victim.crt" -pubkey -noout 2>/dev/null || true)"
key_pub="$(openssl pkey -in "$TLS_DIR/victim.key" -pubout 2>/dev/null || true)"
[[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] ||
    fail "Client certificate and private key do not match"

# rsyslog phai dang chay truoc khi sua (6.1.2.2)
systemctl is-active --quiet rsyslog ||
    fail "rsyslog is not active"

# File cau hinh dich khong duoc la symlink hay thu muc
# Reject unsafe configuration paths
[[ ! -L "$CONFIG" ]] ||
    fail "Configuration is a symbolic link"

if [[ -e "$CONFIG" && ! -f "$CONFIG" ]]; then
    fail "Invalid configuration file"
fi

# Backup vao /root/cis-rsyslog-backup.XXXXXX (quyen 0700): file cau hinh cu (neu co)
# va metadata quyen cac file TLS. KHONG sao chep noi dung khoa rieng.
# Back up existing configuration and certificate metadata (never copy private key contents)
BACKUP_DIR="$(mktemp -d /root/cis-rsyslog-backup.XXXXXX)"
chmod 0700 "$BACKUP_DIR"

HAD_CONFIG=0
RESTART_ATTEMPTED=0

if [[ -f "$CONFIG" ]]; then
    cp -a "$CONFIG" "$BACKUP_DIR/original.conf"
    HAD_CONFIG=1
fi

stat -c '%a %u %g %n' \
    "$TLS_DIR" \
    "$TLS_DIR/ca.crt" \
    "$TLS_DIR/victim.crt" \
    "$TLS_DIR/victim.key" > "$BACKUP_DIR/tls-permissions.meta"
chmod 0600 "$BACKUP_DIR/tls-permissions.meta"

# restore_config: dua file cau hinh ve nhu cu (chep lai ban backup, hoac xoa neu truoc do khong co)
restore_config() {
    if [[ "$HAD_CONFIG" -eq 1 ]]; then
        cp -a "$BACKUP_DIR/original.conf" "$CONFIG"
    else
        rm -f "$CONFIG"
    fi
}

# rollback: chay khi script thoat voi ma khac 0 (trap EXIT):
#   khoi phuc cau hinh -> kiem tra cu phap -> neu da tung restart thi restart lai
#   de dich vu chay voi cau hinh cu
rollback() {
    local rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "Restoring previous configuration" >&2

        if ! restore_config; then
            echo "ERROR: Rollback failed" >&2
            return
        fi

        if ! "$RSYSLOGD_BIN" -N1; then
            echo "ERROR: Restored configuration failed syntax validation" >&2
            return
        fi

        if [[ "$RESTART_ATTEMPTED" -eq 1 ]]; then
            systemctl restart rsyslog &&
                systemctl is-active --quiet rsyslog ||
                echo "ERROR: Service recovery failed" >&2
        fi
    fi
}

# Soan cau hinh moi (RainerScript):
#   global(): chi dinh CA, chung chi va khoa cua client cho driver TLS
#   *.* action(omfwd): chuyen tiep MOI log qua TCP, driver gtls, mode 1 (bat buoc TLS),
#   xac thuc may chu theo ten x509, hang doi LinkedList + thu lai vo han
#   (resumeRetryCount=-1) de khong mat log khi may chu log tam thoi mat ket noi
# Generate approved TLS configuration
cat > "$BACKUP_DIR/new.conf" <<EOF
global(
    DefaultNetstreamDriverCAFile="$TLS_DIR/ca.crt"
    DefaultNetstreamDriverCertFile="$TLS_DIR/victim.crt"
    DefaultNetstreamDriverKeyFile="$TLS_DIR/victim.key"
)

# Forward every facility and priority (*.*), not only one application
*.* action(
    type="omfwd"
    target="$TARGET"
    port="$PORT"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="$PEER"
    queue.type="LinkedList"
    action.resumeRetryCount="-1"
)
EOF

# Tu day tro di loi -> rollback. Cai file quyen 0644 root:root, roi kiem tra cu phap
# toan bo cau hinh rsyslog (che do -N1 = chi kiem tra, khong chay)
# Install and validate configuration before reloading rsyslog
trap rollback EXIT

install -o root -g root -m 0644 \
    "$BACKUP_DIR/new.conf" "$CONFIG"

"$RSYSLOGD_BIN" -N1 ||
    fail "Invalid rsyslog configuration"

# Ap dung: khoi dong lai dich vu va xac nhan dang chay; thanh cong thi bo trap
# Apply configuration
RESTART_ATTEMPTED=1

systemctl restart rsyslog ||
    fail "Cannot restart rsyslog"

systemctl is-active --quiet rsyslog ||
    fail "rsyslog is not active after restart"

trap - EXIT

# Thu bat tay TLS 2 chieu toi may chu log bang openssl s_client (co timeout):
# PASS neu xac minh chung chi OK. Day chi la kiem tra ket noi; viec log co toi noi
# that su duoc kiem chung rieng trong verify_application (gui UUID moi roi tim tren Controller).
# Probe mutual TLS handshake separately from config compliance and log delivery
handshake_status="SKIPPED"
handshake_detail="timeout command unavailable"
if command -v timeout >/dev/null 2>&1; then
    probe_out=""
    probe_rc=0
    probe_out="$(timeout "$HANDSHAKE_TIMEOUT" openssl s_client \
        -connect "$TARGET:$PORT" \
        -CAfile "$TLS_DIR/ca.crt" \
        -cert "$TLS_DIR/victim.crt" \
        -key "$TLS_DIR/victim.key" \
        -verify_hostname "$PEER" \
        -verify_return_error \
        -brief \
        -no_ign_eof </dev/null 2>&1)" || probe_rc=$?

    if [[ "$probe_rc" -eq 0 && "$probe_out" == *"Verification: OK"* ]]; then
        handshake_status="PASS"
        handshake_detail="Verification=OK"
    else
        handshake_status="FAIL"
        handshake_detail="rc=$probe_rc"
    fi
fi

# In ket qua dang KEY=VALUE de Ansible doc va dua vao bao cao
echo "ConfigStatus=CONFIGURED"
echo "SyntaxCheck=PASS"
echo "ServiceStatus=active"
echo "HandshakeStatus=$handshake_status ($handshake_detail)"
echo "DeliveryStatus=UNVERIFIED (verify end-to-end with verify_application using fresh UUID)"
echo "Target=$TARGET:$PORT"
echo "StreamDriver=gtls"
echo "StreamDriverMode=1"
echo "Authentication=x509/name"
echo "PermittedPeer=$PEER"
echo "Backup=$BACKUP_DIR"

# Neu bat buoc bat tay thanh cong (CIS_TLS_REQUIRE_HANDSHAKE=true) ma that bai -> exit 1
if [[ "${CIS_TLS_REQUIRE_HANDSHAKE:-false}" == "true" && "$handshake_status" != "PASS" ]]; then
    echo "ERROR: Mutual TLS handshake probe failed ($handshake_detail)" >&2
    exit 1
fi
