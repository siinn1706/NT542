#!/usr/bin/env bash

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
M1_DIR="${PROJECT_DIR}/roles/member1"

for rule_id in 1.1.1.1 1.1.1.2 1.1.1.3 1.2.1.4 1.5.2; do
    bash -n "${M1_DIR}/files/audit/${rule_id}.sh"
    bash -n "${M1_DIR}/files/remediation/${rule_id}.sh"
done

echo "[PASS] bash -n syntax check for all 10 member1 baseline scripts"

python3 -m unittest "${PROJECT_DIR}/tests/baseline_test.py" -v
