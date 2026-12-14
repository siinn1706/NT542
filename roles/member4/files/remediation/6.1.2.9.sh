#!/usr/bin/env bash

set -euo pipefail
export LC_ALL=C

CONFIG="/etc/rsyslog.d/60-cis-tls-forward.conf"
TLS_DIR="/etc/rsyslog-tls"

TARGET="${CIS_TLS_TARGET:-}"
PORT="${CIS_TLS_PORT:-6514}"
PEER="${CIS_TLS_PEER:-}"
APPROVED="${CIS_TLS_APPROVED:-false}"
HANDSHAKE_TIMEOUT="${CIS_TLS_HANDSHAKE_TIMEOUT:-5}"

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

# Check TLS directory and required certificates (no symlinks, strict key permissions)
[[ ! -L "$TLS_DIR" && -d "$TLS_DIR" ]] ||
    fail "TLS directory missing or unsafe: $TLS_DIR"

for file in ca.crt victim.crt victim.key; do
    [[ ! -L "$TLS_DIR/$file" && -f "$TLS_DIR/$file" && -r "$TLS_DIR/$file" ]] ||
        fail "Missing, symlinked, or unreadable TLS file: $file"
done

key_mode="$(stat -c '%a' "$TLS_DIR/victim.key")"
[[ "$key_mode" =~ ^[0-7]{3,4}$ ]] ||
    fail "Unable to inspect victim.key permissions"
(( (8#$key_mode & 8#0037) == 0 )) ||
    fail "Unsafe permissions on victim.key ($key_mode); expected no group write/exec or world access"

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

openssl verify \
    -purpose sslclient \
    -CAfile "$TLS_DIR/ca.crt" \
    "$TLS_DIR/victim.crt" >/dev/null ||
    fail "Client certificate verification failed"

cert_pub="$(openssl x509 -in "$TLS_DIR/victim.crt" -pubkey -noout 2>/dev/null || true)"
key_pub="$(openssl pkey -in "$TLS_DIR/victim.key" -pubout 2>/dev/null || true)"
[[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] ||
    fail "Client certificate and private key do not match"

systemctl is-active --quiet rsyslog ||
    fail "rsyslog is not active"

# Reject unsafe configuration paths
[[ ! -L "$CONFIG" ]] ||
    fail "Configuration is a symbolic link"

if [[ -e "$CONFIG" && ! -f "$CONFIG" ]]; then
    fail "Invalid configuration file"
fi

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

restore_config() {
    if [[ "$HAD_CONFIG" -eq 1 ]]; then
        cp -a "$BACKUP_DIR/original.conf" "$CONFIG"
    else
        rm -f "$CONFIG"
    fi
}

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

# Generate approved TLS configuration
cat > "$BACKUP_DIR/new.conf" <<EOF
global(
    DefaultNetstreamDriverCAFile="$TLS_DIR/ca.crt"
    DefaultNetstreamDriverCertFile="$TLS_DIR/victim.crt"
    DefaultNetstreamDriverKeyFile="$TLS_DIR/victim.key"
)

if (\$programname == "cis-nginx") then {
    action(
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
}
EOF

# Install and validate configuration before reloading rsyslog
trap rollback EXIT

install -o root -g root -m 0644 \
    "$BACKUP_DIR/new.conf" "$CONFIG"

"$RSYSLOGD_BIN" -N1 ||
    fail "Invalid rsyslog configuration"

# Apply configuration
RESTART_ATTEMPTED=1

systemctl restart rsyslog ||
    fail "Cannot restart rsyslog"

systemctl is-active --quiet rsyslog ||
    fail "rsyslog is not active after restart"

trap - EXIT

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

if [[ "${CIS_TLS_REQUIRE_HANDSHAKE:-false}" == "true" && "$handshake_status" != "PASS" ]]; then
    echo "ERROR: Mutual TLS handshake probe failed ($handshake_detail)" >&2
    exit 1
fi
