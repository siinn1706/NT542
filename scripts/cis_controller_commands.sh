#!/usr/bin/env bash

CIS_CONTROLLER_PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_CONTROLLER_VENV="${CIS_VENV:-$HOME/.venvs/ansible}"

cis_controller_run() (
    set -euo pipefail

    local action="${1:-}"
    local member="${2:-all}"
    local members
    local manual_file
    local inventory="inventory/hosts.ini"
    local run_id
    local report_json=""
    local cleanup_report=0
    local playbook_rc=0
    local validation_rc=0
    local -a extra_vars=()

    cd "$CIS_CONTROLLER_PROJECT_DIR"
    source "$CIS_CONTROLLER_VENV/bin/activate"

    case "$action" in
        audit|remediation|re_audit|verify_application) ;;
        *)
            echo "[ERROR] Invalid action"
            exit 1
            ;;
    esac

    if [[ -z "${CIS_TARGET:-}" || -z "${CIS_TARGET_IP:-}" ]]; then
        echo "[ERROR] CIS_TARGET and CIS_TARGET_IP are required"
        exit 1
    fi

    if [[ ! "$CIS_TARGET" =~ ^[a-zA-Z0-9-]+$ ]]; then
        echo "[ERROR] Invalid target name"
        exit 1
    fi

    if [[ ! -f "$inventory" ]]; then
        echo "[ERROR] Inventory not found"
        exit 1
    fi

    ansible-inventory -i "$inventory" --list |
        python3 -c '
import json
import sys
import ipaddress
import subprocess

data = json.load(sys.stdin)
target, expected_ip = sys.argv[1:]

ipaddress.IPv4Address(expected_ip)

hosts = data.get("victim", {}).get("hosts", [])
meta = data.get("_meta", {}).get("hostvars", {})

assert hosts == [target], "Unexpected victim group"

host = meta[target]

assert host.get("ansible_host") == expected_ip, "Target IP mismatch"
assert host.get("private_ip") == expected_ip, "Private IP mismatch"

addresses = json.loads(
    subprocess.check_output(["ip", "-j", "-4", "addr", "show"])
)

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
    echo "[ACTION] $action"

    if [[ "$action" == "verify_application" ]]; then
        case "$member" in
            initial)
                extra_vars=(-e '{"cis_verify_remote_log":false}')
                ;;
            final)
                extra_vars=()
                ;;
            *)
                echo "[ERROR] Select initial or final"
                exit 1
                ;;
        esac

        if [[ -n "${CIS_LOG_FILE:-}" ]]; then
            mkdir -p "$(dirname "$CIS_LOG_FILE")"
            ansible-playbook \
                -i "$inventory" \
                playbooks/verify_application.yml \
                --limit "$CIS_TARGET" \
                "${extra_vars[@]}" 2>&1 | tee "$CIS_LOG_FILE" || playbook_rc=$?
        else
            ansible-playbook \
                -i "$inventory" \
                playbooks/verify_application.yml \
                --limit "$CIS_TARGET" \
                "${extra_vars[@]}" || playbook_rc=$?
        fi

        exit "$playbook_rc"
    fi

    case "$member" in
        member1|member2|member3|member4)
            members="[\"$member\"]"
            ;;
        all)
            members='["member1","member2","member3","member4"]'
            ;;
        *)
            echo "[ERROR] Select member1-4 or all"
            exit 1
            ;;
    esac

    echo "[MEMBER] $member"

    python3 scripts/init_manual_results.py \
        --target "$CIS_TARGET" \
        --ip "$CIS_TARGET_IP"

    manual_file="manual_results.${CIS_TARGET}.${CIS_TARGET_IP}.yml"
    run_id="${CIS_RUN_ID:-cis-$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM}"

    if [[ -n "${CIS_REPORT_JSON:-}" ]]; then
        report_json="$CIS_REPORT_JSON"
        cleanup_report=0
    else
        report_json="$(mktemp "/tmp/cis_report.${action}.XXXXXX.json")"
        cleanup_report=1
    fi

    cleanup_report_file() {
        if [[ "$cleanup_report" -eq 1 && -n "$report_json" && -f "$report_json" ]]; then
            rm -f "$report_json"
        fi
    }

    handle_interrupt() {
        local sig_name="$1"
        local exit_code="$2"
        local msg="[INCOMPLETE] CIS ${action} interrupted by SIG${sig_name}; report marked incomplete."

        if [[ -n "$report_json" ]]; then
            python3 callback_plugins/cis_report.py \
                --mark-interrupted "$report_json" \
                --run-id "$run_id" \
                --action "$action" \
                --signal "SIG${sig_name}" >/dev/null 2>&1 || true
        fi

        echo "$msg" >&2
        if [[ -n "${CIS_LOG_FILE:-}" ]]; then
            printf '%s\n' "$msg" >> "$CIS_LOG_FILE" 2>/dev/null || true
        fi

        exit "$exit_code"
    }

    trap 'cleanup_report_file' EXIT
    trap 'handle_interrupt INT 130' INT
    trap 'handle_interrupt TERM 143' TERM

    python3 callback_plugins/cis_report.py \
        --init-report "$report_json" \
        --run-id "$run_id" \
        --action "$action" \
        --target "$CIS_TARGET" \
        --member "$member"

    extra_vars=(
        -e "{\"cis_members\":$members}"
        -e "cis_manual_results_file=$manual_file"
        -e "cis_run_id=$run_id"
        -e "cis_action=$action"
        -e "cis_report_json=$report_json"
        -e "cis_member3_dry_run=${CIS_MEMBER3_DRY_RUN:-false}"
        -e "member2_ufw_outgoing_approved=${CIS_APPROVE_UFW:-false}"
        -e "member2_sshd_listen_approved=${CIS_APPROVE_SSH:-false}"
        -e "member4_tls_approved=${CIS_APPROVE_TLS:-false}"
    )

    if [[ -n "${CIS_RULE:-}" ]]; then
        extra_vars+=(-e "cis_rule=$CIS_RULE")
    fi

    if [[ -n "${CIS_LOG_FILE:-}" ]]; then
        mkdir -p "$(dirname "$CIS_LOG_FILE")"
        ANSIBLE_STDOUT_CALLBACK=cis_report \
        CIS_RUN_ID="$run_id" \
        CIS_ACTION="$action" \
        CIS_REPORT_JSON="$report_json" \
            ansible-playbook \
            -i "$inventory" \
            "playbooks/${action}.yml" \
            --limit "$CIS_TARGET" \
            "${extra_vars[@]}" 2>&1 | tee "$CIS_LOG_FILE" || playbook_rc=$?
    else
        ANSIBLE_STDOUT_CALLBACK=cis_report \
        CIS_RUN_ID="$run_id" \
        CIS_ACTION="$action" \
        CIS_REPORT_JSON="$report_json" \
            ansible-playbook \
            -i "$inventory" \
            "playbooks/${action}.yml" \
            --limit "$CIS_TARGET" \
            "${extra_vars[@]}" || playbook_rc=$?
    fi

    if [[ -n "${CIS_LOG_FILE:-}" ]]; then
        python3 callback_plugins/cis_report.py \
            --validate-report "$report_json" \
            --action "$action" \
            --playbook-rc "$playbook_rc" 2>&1 | tee -a "$CIS_LOG_FILE" || validation_rc=$?
    else
        python3 callback_plugins/cis_report.py \
            --validate-report "$report_json" \
            --action "$action" \
            --playbook-rc "$playbook_rc" || validation_rc=$?
    fi

    exit "$validation_rc"
)

cis-audit() {
    cis_controller_run audit "${1:-all}"
}

cis-remediate() {
    if [[ "$#" -ne 1 ]]; then
        echo "Usage: cis-remediate member1|member2|member3|member4|all"
        return 1
    fi

    cis_controller_run remediation "$1"
}

cis-reaudit() {
    cis_controller_run re_audit "${1:-all}"
}

cis-verify() {
    cis_controller_run verify_application "${1:-final}"
}
