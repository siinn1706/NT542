#!/usr/bin/env bash
# =============================================================================
# demo-verify.sh - Kiem chung ung dung va kenh log sau khi hardening (chay tren Controller)
# Goi playbooks/verify_application.yml voi cac che do:
#   initial      : Nginx + journald + bat tay mTLS (chua kiem tra log tu xa)
#   final        : nhu initial + kiem tra log that su toi may chu log
#   demo-initial : bat buoc co WordPress + MariaDB, chua kiem tra log tu xa
#   demo         : day du + yeu cau net.ipv4.ip_forward=0
#   restart      : nhu demo + khoi dong lai container, kiem tra du lieu con nguyen
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${CIS_VENV:-$HOME/.venvs/ansible}"
INVENTORY="inventory/hosts.ini"
VERIFY_INTERNET="true"
VERIFY_TLS="true"
MODE="final"

usage() {
    cat <<'EOF'
Usage: CIS_TARGET=<host> CIS_TARGET_IP=<ipv4> scripts/demo-verify.sh [OPTIONS] [MODE]
Modes:
  initial       Verify Nginx, journald UUID, and mTLS handshake (auto-detect WordPress+MariaDB, skip remote log)
  final         Verify Nginx, journald UUID, mTLS handshake, and remote log delivery (auto-detect WordPress+MariaDB)
  demo-initial  Require WordPress+MariaDB + Nginx + journald + mTLS handshake (skip remote log)
  demo          Require WordPress+MariaDB + Nginx + journald + mTLS + remote log + ip_forward=0
  restart       Same as demo, plus container restart persistence check (never deletes volumes)

Options:
  --no-internet         Skip container outbound internet check
  --skip-tls            Skip mutual TLS handshake check
  --inventory <path>    Inventory path relative to repo root or absolute (default: inventory/hosts.ini)
  --help                Show this help message
EOF
}

fail() {
    echo "[ERROR] $*" >&2
    exit 1
}

# Doc tuy chon va che do (tham so vi tri)
POSITIONAL=()
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --no-internet)
            VERIFY_INTERNET="false"
            shift
            ;;
        --skip-tls)
            VERIFY_TLS="false"
            shift
            ;;
        --inventory)
            [[ "$#" -ge 2 ]] || fail "Missing value for --inventory"
            INVENTORY="$2"
            shift 2
            ;;
        --help)
            usage
            exit 0
            ;;
        -*)
            fail "Unknown option: $1"
            ;;
        *)
            POSITIONAL+=("$1")
            shift
            ;;
    esac
done

if [[ "${#POSITIONAL[@]}" -gt 1 ]]; then
    fail "Expected at most one mode argument"
fi
if [[ "${#POSITIONAL[@]}" -eq 1 ]]; then
    MODE="${POSITIONAL[0]}"
fi

# Chuyen che do thanh cac co cho playbook
REMOTE_LOG="true"
DEMO_STACK="auto"
DEMO_RESTART="false"
REQUIRE_IP_FORWARD_ZERO="false"

case "$MODE" in
    initial)
        REMOTE_LOG="false"
        DEMO_STACK="auto"
        ;;
    final)
        REMOTE_LOG="true"
        DEMO_STACK="auto"
        ;;
    demo-initial)
        REMOTE_LOG="false"
        DEMO_STACK="true"
        ;;
    demo)
        REMOTE_LOG="true"
        DEMO_STACK="true"
        REQUIRE_IP_FORWARD_ZERO="true"
        ;;
    restart)
        REMOTE_LOG="true"
        DEMO_STACK="true"
        DEMO_RESTART="true"
        REQUIRE_IP_FORWARD_ZERO="true"
        ;;
    *)
        fail "Invalid mode: $MODE (expected initial, final, demo-initial, demo, or restart)"
        ;;
esac

cd "$PROJECT_DIR"

if [[ -f "$VENV_DIR/bin/activate" ]]; then
    # shellcheck source=/dev/null
    source "$VENV_DIR/bin/activate"
fi

command -v ansible-playbook >/dev/null 2>&1 || fail "ansible-playbook not found"
command -v ansible-inventory >/dev/null 2>&1 || fail "ansible-inventory not found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"

[[ -n "${CIS_TARGET:-}" && -n "${CIS_TARGET_IP:-}" ]] || fail "CIS_TARGET and CIS_TARGET_IP are required"
[[ "$CIS_TARGET" =~ ^[a-zA-Z0-9-]+$ ]] || fail "Invalid CIS_TARGET name"
[[ -f "$INVENTORY" ]] || fail "Inventory not found: $INVENTORY"

# Kiem tra an toan truoc khi chay (doc inventory bang ansible-inventory, xu ly bang Python):
#   - nhom victim chi co DUNG 1 may = CIS_TARGET, IP khop CIS_TARGET_IP (tranh chay nham may)
#   - lenh phai chay tren chinh Controller (IP member4_tls_target la IP cua may nay)
ansible-inventory -i "$INVENTORY" --list |
    python3 -c '
import ipaddress
import json
import subprocess
import sys

data = json.load(sys.stdin)
target, expected_ip = sys.argv[1:3]

ipaddress.IPv4Address(expected_ip)

hosts = data.get("victim", {}).get("hosts", [])
meta = data.get("_meta", {}).get("hostvars", {})

assert hosts == [target], "Unexpected victim group"
host = meta[target]
assert host.get("ansible_host") == expected_ip, "Target IP mismatch"
assert host.get("private_ip") == expected_ip, "Private IP mismatch"

addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show"]))
local_ips = {
    addr["local"]
    for interface in addresses
    for addr in interface.get("addr_info", [])
}
assert host.get("member4_tls_target") in local_ips, \
    "Command must run on the EC2 Controller"
print("[PASS] Controller and Victim validated")
' "$CIS_TARGET" "$CIS_TARGET_IP"

echo "[TARGET] $CIS_TARGET ($CIS_TARGET_IP)"
echo "[VERIFY_MODE] $MODE"

# Chay playbook kiem chung voi cac co da tinh
ansible-playbook \
    -i "$INVENTORY" \
    playbooks/verify_application.yml \
    --limit "$CIS_TARGET" \
    -e "cis_verify_remote_log=${REMOTE_LOG}" \
    -e "cis_verify_tls_handshake=${VERIFY_TLS}" \
    -e "cis_verify_internet=${VERIFY_INTERNET}" \
    -e "cis_verify_demo_stack=${DEMO_STACK}" \
    -e "cis_verify_demo_restart=${DEMO_RESTART}" \
    -e "cis_verify_require_ip_forward_disabled=${REQUIRE_IP_FORWARD_ZERO}"
