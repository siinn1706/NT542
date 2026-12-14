#!/usr/bin/env bash
# =============================================================================
# demo-setup.sh - Dung ung dung demo tren Victim (chay tren Controller)
# Mac dinh chi Nginx; --with-wordpress them WordPress + MariaDB. Goi
# playbooks/setup_application.yml voi cac co phe duyet tuong ung tham so.
# Xem --help de biet tung tuy chon.
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${CIS_VENV:-$HOME/.venvs/ansible}"
INVENTORY="inventory/hosts.ini"
WITH_WORDPRESS="false"
SECRETS_FILE=""
GENERATE_SECRETS="false"
STRICT_PREFLIGHT="false"
ALLOW_DB_RECREATE="false"
ALLOW_WP_RECREATE="false"
ALWAYS_BACKUP="false"
RUN_VERIFY="false"
RUN_VERIFY_RESTART="false"

# usage: huong dan su dung
usage() {
    cat <<'EOF'
Usage: CIS_TARGET=<host> CIS_TARGET_IP=<ipv4> scripts/demo-setup.sh [OPTIONS]
  --nginx-only                Deploy Nginx loopback demo only (default)
  --with-wordpress            Also deploy opt-in WordPress + MariaDB loopback stack
  --secrets-file <path>       Untracked YAML/JSON file with cis_demo_db_root_password & cis_demo_db_password (mode 0600)
  --generate-secrets          Generate random 32-char DB passwords on Victim if secret files do not yet exist
  --strict-preflight          Fail if host RAM/disk or port conflicts prevent WordPress+MariaDB deployment
  --allow-db-recreate         Approve recreating cis-mariadb container if runtime spec changed (never deletes volumes)
  --allow-wordpress-recreate  Approve recreating cis-wordpress container if runtime spec changed (never deletes volumes)
  --always-backup             Run MariaDB backup + scratch-restore test even when no DB change is pending
  --verify                    Run demo-verify.sh after setup
  --verify-restart            Run demo-verify.sh restart mode after setup
  --inventory <path>          Inventory path relative to repo root or absolute (default: inventory/hosts.ini)
  --help                      Show this help message
EOF
}

fail() {
    echo "[ERROR] $*" >&2
    exit 1
}

# Doc tham so dong lenh
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --nginx-only)
            WITH_WORDPRESS="false"
            shift
            ;;
        --with-wordpress)
            WITH_WORDPRESS="true"
            shift
            ;;
        --secrets-file)
            [[ "$#" -ge 2 ]] || fail "Missing value for --secrets-file"
            SECRETS_FILE="$2"
            shift 2
            ;;
        --generate-secrets)
            GENERATE_SECRETS="true"
            shift
            ;;
        --strict-preflight)
            STRICT_PREFLIGHT="true"
            shift
            ;;
        --allow-db-recreate)
            ALLOW_DB_RECREATE="true"
            shift
            ;;
        --allow-wordpress-recreate)
            ALLOW_WP_RECREATE="true"
            shift
            ;;
        --always-backup)
            ALWAYS_BACKUP="true"
            shift
            ;;
        --verify)
            RUN_VERIFY="true"
            shift
            ;;
        --verify-restart)
            RUN_VERIFY="true"
            RUN_VERIFY_RESTART="true"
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
        *)
            fail "Unknown argument: $1"
            ;;
    esac
done

cd "$PROJECT_DIR"

# Kich hoat venv Ansible va kiem tra cong cu can thiet, bien CIS_TARGET/CIS_TARGET_IP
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

# File mat khau: phai la file thuong, KHONG duoc nam trong Git, quyen khong qua 600
if [[ -n "$SECRETS_FILE" ]]; then
    [[ -f "$SECRETS_FILE" && ! -L "$SECRETS_FILE" ]] || fail "Secrets file must be an existing regular file: $SECRETS_FILE"
    if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        if git ls-files --error-unmatch "$SECRETS_FILE" >/dev/null 2>&1; then
            fail "Refusing to use Git-tracked secrets file: $SECRETS_FILE"
        fi
    fi
    perm="$(stat -c '%a' "$SECRETS_FILE" 2>/dev/null || true)"
    if [[ -n "$perm" && $(( 8#$perm & 8#077 )) -ne 0 ]]; then
        fail "Secrets file permissions too permissive ($perm); restrict with chmod 600 $SECRETS_FILE"
    fi
fi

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

# Bien truyen cho playbook (moi co rui ro deu mac dinh false)
EXTRA_ARGS=(
    -e "cis_application_setup_approved=true"
    -e "cis_application_require_private_host=true"
    -e "cis_demo_stack_enabled=${WITH_WORDPRESS}"
    -e "cis_demo_strict_preflight=${STRICT_PREFLIGHT}"
    -e "cis_demo_generate_secrets=${GENERATE_SECRETS}"
    -e "cis_demo_allow_db_recreate=${ALLOW_DB_RECREATE}"
    -e "cis_demo_allow_wordpress_recreate=${ALLOW_WP_RECREATE}"
    -e "cis_demo_always_backup=${ALWAYS_BACKUP}"
)

if [[ -n "$SECRETS_FILE" ]]; then
    EXTRA_ARGS+=(-e "@${SECRETS_FILE}")
fi

echo "[TARGET] $CIS_TARGET ($CIS_TARGET_IP)"
echo "[DEMO_STACK] with_wordpress=$WITH_WORDPRESS"

ansible-playbook \
    -i "$INVENTORY" \
    playbooks/setup_application.yml \
    --limit "$CIS_TARGET" \
    "${EXTRA_ARGS[@]}"

# Tuy chon: chay demo-verify.sh ngay sau khi dung xong
if [[ "$RUN_VERIFY" == "true" ]]; then
    if [[ "$RUN_VERIFY_RESTART" == "true" ]]; then
        bash "$PROJECT_DIR/scripts/demo-verify.sh" --inventory "$INVENTORY" restart
    elif [[ "$WITH_WORDPRESS" == "true" ]]; then
        bash "$PROJECT_DIR/scripts/demo-verify.sh" --inventory "$INVENTORY" demo
    else
        bash "$PROJECT_DIR/scripts/demo-verify.sh" --inventory "$INVENTORY" final
    fi
fi
