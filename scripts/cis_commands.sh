#!/usr/bin/env bash
# =============================================================================
# cis_commands.sh - Lenh tat dung tren MAY CA NHAN (nap bang: source scripts/cis_commands.sh)
#   cis-refresh : kiem tra credential AWS, lay IP hien tai cua may ca nhan + EC2,
#                 cap nhat Security Group cho phep IP moi SSH vao (IP nha mang hay doi)
#   cis-connect : SSH vao Controller
#   cis-audit/remediate/reaudit/ssh: CO Y bao loi -> moi thao tac CIS phai chay tren
#                 Controller (dung cis_controller_commands.sh o do)
# =============================================================================
CIS_PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_VENV="${CIS_VENV:-$HOME/.venvs/ansible}"
# CIS operations must run on Controller.
# Ham chan: nhac nguoi dung SSH vao Controller truoc
cis_run() {
    echo "[ERROR] CIS operations must run on Controller."
    echo "[INFO] Run cis-connect first."
    return 1
}

cis-audit() {
    cis_run
}

cis-remediate() {
    cis_run
}

cis-reaudit() {
    cis_run
}

cis-ssh() {
    cis_run
}

# cis-refresh: chay sau moi lan bat lai Lab (IP public EC2 va IP nha co the doi)
cis-refresh() {
    local project="$CIS_PROJECT_DIR"
    local venv="$CIS_VENV"

    cd "$project" || return 1
    source "$venv/bin/activate" || return 1

    echo "[1/3] Checking AWS Credentials..."
    aws sts get-caller-identity > /dev/null || return 1

    echo "[2/3] Updating network information..."
    source "$project/scripts/network_info.sh" || return 1

    echo "[3/3] Updating Security Group..."
    ansible-playbook playbooks/update_security_group.yml || return 1

    echo "[SUCCESS] AWS environment is ready."
    echo "[INFO] Run cis-connect to access Controller."
}

# cis-connect: SSH vao Controller bang khoa .pem cua AWS (can chay cis-refresh truoc)
cis-connect() {
    if [[ -z "${CONTROLLER_PUBLIC_IP:-}" ]]; then
        echo "[ERROR] Please run cis-refresh first."
        return 1
    fi

    ssh -i "$HOME/.ssh/cis-benchmark.pem" \
        ubuntu@"$CONTROLLER_PUBLIC_IP"
}
