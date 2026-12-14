#!/usr/bin/env bash
# =============================================================================
# bootstrap.sh - Chuan bi moi truong tren MAY CA NHAN (WSL/Linux) lan dau
# 6 buoc: kiem tra lenh can co -> tao Python venv -> pip install requirements.txt ->
# cai Ansible collections (requirements.yml) -> kiem tra ansible -> kiem tra mau
# file danh gia thu cong (manual results).
# =============================================================================

set -euo pipefail

# Thu muc goc du an (cha cua scripts/) va duong dan venv (doi duoc qua CIS_VENV)
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="${CIS_VENV:-$HOME/.venvs/ansible}"

cd "$PROJECT_DIR"

echo "[1/6] Checking system dependencies..."

# Thieu lenh nao thi dung ngay (aws = AWS CLI de lam viec voi AWS Academy)
for command in python3 git ssh scp tar curl aws; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "[ERROR] Missing dependency: $command"
        exit 1
    fi
done

echo "[2/6] Preparing Python virtual environment..."

# Tao venv neu chua co (cai goi Python tach biet khoi he thong)
if [[ ! -x "$VENV/bin/python" ]]; then
    python3 -m venv "$VENV"
else
    echo "[INFO] Existing virtual environment detected"
fi

source "$VENV/bin/activate"

echo "[3/6] Installing Python dependencies..."

# Cai ansible-core, boto3/botocore (thu vien AWS)...
python -m pip install -r requirements.txt

echo "[4/6] Installing Ansible collections..."

# Cai collection amazon.aws, community.general...
ansible-galaxy collection install -r requirements.yml

echo "[5/6] Checking Ansible environment..."

ansible --version
ansible-galaxy collection list amazon.aws

echo "[6/6] Checking manual assessment templates..."

# Kiem tra file mau ket qua danh gia thu cong (8 rule Manual)
python scripts/init_manual_results.py --check

echo "========================================"
echo "[SUCCESS] Bootstrap completed"
echo "========================================"
echo "Project: $PROJECT_DIR"
echo "Virtual environment: $VENV"
echo ""
echo "Activate environment:"
echo "source \"$VENV/bin/activate\""
echo ""
echo "Load WSL helper:"
echo "source \"$PROJECT_DIR/scripts/cis_commands.sh\""
