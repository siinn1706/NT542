#!/usr/bin/env bash
# =============================================================================
# verify_and_cancel_rollback.sh - XAC NHAN DICH VU CON SONG roi HUY TIMER ROLLBACK
# Khong copy len Victim: confirm-management.yml gui noi dung file qua stdin cua
# 1 phien SSH MOI tu Controller ('sudo -n env ... bash -s').
# Chay lan luot 7 buoc kiem tra; BAT KY buoc nao loi -> GIU timer (exit 2) de
# systemd tu rollback cau hinh 4.1.4 / 5.1.24 khi het gio.
#   1. Phien SSH moi den tu dung IP Controller
#   2. Timer rollback van con, service rollback chua chay
#   3. DNS phan giai duoc
#   4. Ung dung HTTP noi bo tra ve 200
#   5. Ket noi toi may nhan log 6514 (mTLS neu co chung chi)
#   6. Trang thai CIS dich van dung (UFW deny outgoing / sshd dung dia chi)
#   7. Huy timer, kiem tra lai lan nua
# Rieng viec chay duoc qua 'sudo -n' da chung minh sudo con hoat dong.
# =============================================================================

set -euo pipefail

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

# Tham so truyen qua env tu confirm-management.yml
l_root="${CIS_TEST_ROOT:-}"
l_unit="${CIS_ROLLBACK_UNIT:-}"
l_expected_controller_ip="${CIS_EXPECTED_CONTROLLER_IP:-}"
l_verify_mode="${CIS_VERIFY_MODE:-none}"
l_sshd_addr="${CIS_SSHD_LISTEN_ADDRESS:-}"
l_sshd_port="${CIS_SSHD_LISTEN_PORT:-22}"
l_dns_name="${CIS_VERIFY_DNS_NAME:-example.com}"
l_http_url="${CIS_VERIFY_HTTP_URL:-http://127.0.0.1:8080/}"
l_recv_host="${CIS_VERIFY_RECEIVER_HOST:-}"
l_recv_port="${CIS_VERIFY_RECEIVER_PORT:-}"
l_tls_dir="${CIS_VERIFY_TLS_DIR:-/etc/rsyslog-tls}"
l_tls_peer="${CIS_VERIFY_TLS_PEER:-}"
l_require_tls="${CIS_VERIFY_REQUIRE_TLS:-false}"

# Bao loi va thoat ma 2 NHUNG KHONG huy timer -> rollback se tu chay
fail_keep_timer() {
    echo "ERROR: $*" >&2
    if [[ -n "$l_unit" ]]; then
        echo "ROLLBACK_TIMER_KEPT: ${l_unit}.timer remains active" >&2
    fi
    exit 2
}

if [[ -n "$l_root" ]]; then
    l_root="${l_root%/}"
    [[ -n "$l_root" && -d "$l_root" ]] || fail_keep_timer "Invalid CIS_TEST_ROOT"
elif [[ "$EUID" -ne 0 ]]; then
    fail_keep_timer "Root privileges required (sudo verification failed)"
fi

# Ten unit chi gom ky tu an toan (chong chen lenh vao systemctl)
[[ -n "$l_unit" && "$l_unit" =~ ^[a-zA-Z0-9._-]+$ ]] || fail_keep_timer "Invalid or missing CIS_ROLLBACK_UNIT"

command -v systemctl >/dev/null 2>&1 || fail_keep_timer "systemctl not found"
command -v python3 >/dev/null 2>&1 || fail_keep_timer "python3 not found"

# (1) IP nguon cua phien SSH (cot 1 SSH_CONNECTION) phai la Controller
# 1. Verify fresh SSH source if expected controller IP is provided
if [[ -n "$l_expected_controller_ip" ]]; then
    l_ssh_client_ip=""
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        l_ssh_client_ip="$(awk '{print $1}' <<< "$SSH_CONNECTION")"
    elif [[ -z "$l_root" ]]; then
        pid="$$"
        depth=0
        while [[ "$pid" -gt 1 && "$depth" -lt 16 ]]; do
            if [[ -r "/proc/${pid}/environ" ]]; then
                l_ssh_conn="$(tr '\0' '\n' < "/proc/${pid}/environ" 2>/dev/null | awk -F= '!found && $1 == "SSH_CONNECTION" {print substr($0, index($0, "=") + 1); found=1}' || true)"
                if [[ -n "$l_ssh_conn" ]]; then
                    l_ssh_client_ip="$(awk '{print $1}' <<< "$l_ssh_conn")"
                    break
                fi
            fi
            pid="$(awk '/^PPid:[[:space:]]+/ {print $2; exit}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
            [[ "$pid" =~ ^[0-9]+$ ]] || pid=0
            depth=$((depth + 1))
        done
    fi
    [[ "$l_ssh_client_ip" == "$l_expected_controller_ip" ]] || \
        fail_keep_timer "SSH source IP (${l_ssh_client_ip:-N/A}) does not match controller ($l_expected_controller_ip)"
fi

# (2) Timer phai con chay va rollback chua bi kich hoat (neu da rollback thi
# khong co gi de xac nhan)
# 2. Ensure rollback timer is still active and rollback service has NOT fired
systemctl is-active --quiet "${l_unit}.timer" 2>/dev/null || \
    fail_keep_timer "Rollback timer ${l_unit}.timer is not active"

if systemctl is-active --quiet "${l_unit}.service" 2>/dev/null; then
    fail_keep_timer "Rollback service ${l_unit}.service is already running"
fi

# (3) Phan giai ten mien (getent, hoac python neu khong co getent)
# -> chung minh luat UFW cho DNS ra van dung
# 3. Verify DNS resolution
if [[ "$l_dns_name" != "skip" ]]; then
    l_dns_resolved=""
    if command -v getent >/dev/null 2>&1; then
        l_dns_resolved="$(getent ahostsv4 "$l_dns_name" 2>/dev/null | awk 'NR == 1 {print $1}' || true)"
    else
        l_dns_resolved="$(
            python3 - "$l_dns_name" <<'PYEOF' 2>/dev/null || true
import socket, sys
infos = socket.getaddrinfo(sys.argv[1], None, socket.AF_INET, socket.SOCK_STREAM)
if infos:
    print(infos[0][4][0])
PYEOF
        )"
    fi
    [[ -n "$l_dns_resolved" ]] || fail_keep_timer "DNS resolution check failed for $l_dns_name"
fi

# (4) Goi ung dung demo (Nginx 127.0.0.1:8080), bo qua proxy, can HTTP 200
# 4. Verify local application HTTP endpoint returns 200
if [[ "$l_http_url" != "skip" ]]; then
    l_http_code=""
    if command -v curl >/dev/null 2>&1; then
        l_http_code="$(curl -sS --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code}' "$l_http_url" 2>/dev/null || true)"
    else
        l_http_code="$(
            python3 - "$l_http_url" <<'PYEOF' 2>/dev/null || true
import sys, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(sys.argv[1], timeout=10) as resp:
    print(resp.status)
PYEOF
        )"
    fi
    [[ "$l_http_code" == "200" ]] || fail_keep_timer "HTTP check failed for $l_http_url (status=${l_http_code:-N/A})"
fi

# (5) Kiem tra kenh gui log: tu tim target/port trong /etc/rsyslog.d neu chua
# duoc truyen; neu co du ca.crt / victim.crt / victim.key thi bat tay mTLS bang
# openssl s_client (yeu cau 'Verification: OK' va dung ten peer); khong co
# chung chi thi chi thu ket noi TCP (tru khi bat buoc TLS)
# 5. Verify log receiver connection on port 6514
if [[ "$l_recv_host" != "skip" ]]; then
    if [[ -z "$l_recv_host" || -z "$l_recv_port" ]]; then
        l_detected_pair="$(
            python3 - "$l_root" <<'PYEOF' 2>/dev/null || true
import glob, os, re, sys
root_dir = sys.argv[1]
rsyslog_dir = (root_dir + "/etc/rsyslog.d") if root_dir else "/etc/rsyslog.d"
if os.path.isdir(rsyslog_dir):
    for p in sorted(glob.glob(os.path.join(rsyslog_dir, "*.conf"))):
        with open(p, "r", encoding="utf-8", errors="ignore") as fh:
            cleaned = "\n".join(ln for ln in fh.read().splitlines() if not re.match(r"^\s*#", ln))
        if "omfwd" in cleaned and "gtls" in cleaned:
            mt = re.search(r'target\s*=\s*"([^"]+)"', cleaned)
            mp = re.search(r'port\s*=\s*"(\d+)"', cleaned)
            if mt:
                print(mt.group(1), mp.group(1) if mp else "6514")
                sys.exit(0)
PYEOF
        )"
        if [[ -n "$l_detected_pair" ]]; then
            read -r l_det_host l_det_port <<< "$l_detected_pair"
            if [[ -z "$l_recv_host" ]]; then
                l_recv_host="$l_det_host"
            fi
            if [[ -z "$l_recv_port" ]]; then
                l_recv_port="$l_det_port"
            fi
        fi
    fi

    if [[ -z "$l_recv_host" ]]; then
        l_recv_host="$l_expected_controller_ip"
    fi
    if [[ -z "$l_recv_port" ]]; then
        l_recv_port="6514"
    fi

    [[ -n "$l_recv_host" ]] || fail_keep_timer "Receiver host for port $l_recv_port is unknown"
    [[ "$l_recv_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$l_recv_port >= 1 && 10#$l_recv_port <= 65535 )) || \
        fail_keep_timer "Invalid receiver port: $l_recv_port"

    l_tls_path="${l_root}${l_tls_dir}"
    if [[ -f "${l_tls_path}/ca.crt" && -f "${l_tls_path}/victim.crt" && -f "${l_tls_path}/victim.key" ]] && command -v openssl >/dev/null 2>&1; then
        a_tls_cmd=(
            openssl s_client
            -connect "${l_recv_host}:${l_recv_port}"
            -CAfile "${l_tls_path}/ca.crt"
            -cert "${l_tls_path}/victim.crt"
            -key "${l_tls_path}/victim.key"
            -verify_return_error
            -brief
            -no_ign_eof
        )
        if [[ -n "$l_tls_peer" ]]; then
            a_tls_cmd+=(-verify_hostname "$l_tls_peer")
        fi
        if command -v timeout >/dev/null 2>&1; then
            l_tls_out="$(timeout 10 "${a_tls_cmd[@]}" </dev/null 2>&1 || true)"
        else
            l_tls_out="$("${a_tls_cmd[@]}" </dev/null 2>&1 || true)"
        fi
        grep -q 'Verification: OK' <<< "$l_tls_out" || \
            fail_keep_timer "mTLS verification failed for ${l_recv_host}:${l_recv_port}"
    else
        [[ "$l_require_tls" != "true" ]] || \
            fail_keep_timer "TLS certificates missing under $l_tls_path while CIS_VERIFY_REQUIRE_TLS=true"
        python3 - "$l_recv_host" "$l_recv_port" <<'PYEOF' || fail_keep_timer "TCP connect failed to receiver ${l_recv_host}:${l_recv_port}"
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=10):
    pass
PYEOF
    fi
fi

# (6) Ham kiem tra trang thai dich: ufw -> policy outgoing deny/reject;
# sshd -> socket nghe dung dia chi:cong; none -> bo qua
# 6. Verify CIS target state before cancelling rollback
verify_target_state() {
    case "$l_verify_mode" in
        ufw)
            command -v ufw >/dev/null 2>&1 || fail_keep_timer "ufw command not found"
            local st pol
            st="$(ufw status verbose 2>/dev/null)" || fail_keep_timer "Cannot read UFW status"
            grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<< "$st" || \
                fail_keep_timer "UFW is not active"
            pol="$(
                awk '
                    /^Default:/ {
                        line = $0
                        sub(/^Default:[[:space:]]*/, "", line)
                        n = split(line, parts, ",")
                        for (i = 1; i <= n; i++) {
                            gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
                            if (parts[i] ~ /\(outgoing\)$/) {
                                print parts[i]
                                exit
                            }
                        }
                    }
                ' <<< "$st"
            )"
            [[ "$pol" == "deny (outgoing)" || "$pol" == "reject (outgoing)" ]] || \
                fail_keep_timer "UFW outgoing policy is not compliant (${pol:-N/A})"
            ;;
        sshd)
            [[ -n "$l_sshd_addr" ]] || fail_keep_timer "CIS_SSHD_LISTEN_ADDRESS required for sshd verification"
            command -v ss >/dev/null 2>&1 || fail_keep_timer "ss command not found"
            local sockets rt
            sockets="$(ss -H -lnt "sport = :$l_sshd_port" 2>/dev/null)" || fail_keep_timer "Cannot read sshd listening sockets"
            rt="$(awk '{print $4}' <<< "$sockets" | sort -u)"
            [[ "$rt" == "${l_sshd_addr}:${l_sshd_port}" ]] || \
                fail_keep_timer "sshd runtime sockets (${rt:-N/A}) do not match ${l_sshd_addr}:${l_sshd_port}"
            ;;
        none)
            ;;
        *)
            fail_keep_timer "Unknown CIS_VERIFY_MODE: $l_verify_mode"
            ;;
    esac
}

verify_target_state

# (7) Moi thu deu OK -> dung timer, reset trang thai unit, kiem tra timer/service
# khong con active, roi kiem tra trang thai dich LAN NUA cho chac
# 7. Cancel rollback timer only after all checks pass
if systemctl is-active --quiet "${l_unit}.service" 2>/dev/null; then
    fail_keep_timer "Rollback service ${l_unit}.service started before timer cancellation"
fi

systemctl stop "${l_unit}.timer"
systemctl reset-failed "${l_unit}.service" "${l_unit}.timer" >/dev/null 2>&1 || true

if systemctl is-active --quiet "${l_unit}.timer" 2>/dev/null; then
    fail_keep_timer "Rollback timer ${l_unit}.timer is still active after stop"
fi

if systemctl is-active --quiet "${l_unit}.service" 2>/dev/null; then
    fail_keep_timer "Rollback service ${l_unit}.service became active during cancellation"
fi

verify_target_state

echo "Verified SSH, sudo, DNS, HTTP, receiver ${l_recv_host:-skipped}:${l_recv_port:-none}, and cancelled ${l_unit}.timer"
exit 0
