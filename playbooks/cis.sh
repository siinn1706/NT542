#!/usr/bin/env bash
# Chay tren VICTIM (sudo). Vong CIS: audit -> remediate -> confirm -> manual -> reaudit.
#   cis.sh audit [ID]              cham 28 muc, xuat reports/audit-<run>.csv + evidence-<run>/
#   cis.sh remediate [ID]          sua cac muc Automated dang FAIL, xuat remediation-<run>.csv
#   cis.sh manual [--dry-run] [ID] sua cac muc Manual dang FAIL (can CIS_APPROVE_MANUAL_FIX=true)
#   cis.sh confirm                 huy hen gio tu khoi phuc UFW/SSH sau khi SSH moi vao duoc
#   cis.sh reaudit [ID]            cham lai, xuat reaudit-<run>.csv va compare-<run>.csv
#   cis.sh all                     audit, remediate, manual, reaudit
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "$HERE/../common/lib.sh"
# shellcheck source=../common/report.sh
. "$HERE/../common/report.sh"
for f in "$ROOT"/audit/*.sh "$ROOT"/remediation/*.sh; do
    # shellcheck disable=SC1090
    . "$f"
done
load_config

# Muc can bien phe duyet rieng (thay doi co the cat SSH hoac duong log).
declare -A APPROVAL=([4.1.4]=CIS_APPROVE_UFW [5.1.24]=CIS_APPROVE_SSH [6.1.2.9]=CIS_APPROVE_TLS)
# Mo ta viec sua Manual, in ra khi --dry-run.
declare -A MANUAL_PLAN=(
    [1.1.1.11]="blacklist + install /bin/false cac module FS khong dung"
    [1.2.2.1]="apt-mark unhold, apt update, apt upgrade"
    [2.1.4]="stop + mask dich vu nghe ngoai ALLOWED_LISTEN"
    [3.1.1]="khong sua, chi xac dinh trang thai"
    [6.1.1.1.4]="comment tmpfiles noi quyen, chmod journal 0640"
    [6.1.1.1.5]="ghi journald.conf.d/60-cis-rotation.conf, comment khoa o drop-in khac"
    [6.2.3.30]="augenrules --load"
    [7.1.13]="bo SUID/SGID cua file khong thuoc goi nao"
)

# Thu tu sua: mang (4.1.4, 5.1.24) sau cung de khong mat ket noi giua chung.
ordered_ids() {
    rule_ids "$1" | grep -vxE '4\.1\.4|5\.1\.24'
    rule_ids "$1" | grep -xE '4\.1\.4|5\.1\.24'
}

# Tu choi chay tren controller (may dang giu CONTROLLER_IP).
not_controller() {
    [[ -n ${CONTROLLER_IP:-} ]] && ip -4 -o addr | grep -q "inet $CONTROLLER_IP/" &&
        die "may nay giu CONTROLLER_IP ($CONTROLLER_IP): cis.sh chi chay tren victim"
}

# Luong sua cua mot muc: audit PASS -> SKIP; thieu phe duyet -> SKIP; fix; audit lai.
# mode=manual thi khoi phuc file da sao luu neu sua xong ma van FAIL.
fix_one() {
    local id=$1 mode=$2 rc fixdetail
    BK_FILES=()
    call_rule audit "$id" && { record "$id" SKIP "da dat: $DETAIL"; return; }
    if [[ $mode == dry-run ]]; then
        record "$id" SKIP "dry-run, se: ${MANUAL_PLAN[$id]:-sua} | hien: $DETAIL"; return
    fi
    if [[ -n ${APPROVAL[$id]:-} ]] && ! need_approval "${APPROVAL[$id]}"; then
        record "$id" SKIP "$DETAIL"; return
    fi
    call_rule fix "$id"; rc=$?; fixdetail=$DETAIL
    if [[ $rc != 0 ]]; then
        [[ $mode == manual ]] && restore_rule
        record "$id" ERROR "${fixdetail:-fix rc=$rc}"; return
    fi
    if call_rule audit "$id"; then
        record "$id" FIXED "$DETAIL${fixdetail:+ ($fixdetail)}"
    else
        [[ $mode == manual ]] && restore_rule && DETAIL+=" (da khoi phuc)"
        record "$id" FAIL "$DETAIL"
    fi
}

# Xoa ket qua cu de moi buoc (trong `all`) xuat CSV rieng.
reset_results() { RES_ID=() RES_STATUS=() RES_DETAIL=(); }

cmd_audit() {
    local kind=$1 id=${2:-} before out rc
    reset_results
    # shellcheck disable=SC2046
    run_rules audit ${id:-$(rule_ids)}
    summary; rc=$?
    # Chay rieng 1 muc thi ghi ten co ID, de khong lam moc so sanh cho reaudit.
    out="$REPORTS/$kind-${id:+$id-}$RUN_ID.csv"
    before=$(latest_csv audit)
    export_csv "$out"
    echo "Bang chung Manual: $REPORTS/evidence-$RUN_ID/"
    if [[ $kind == reaudit && -z $id ]]; then
        [[ -n $before ]] && compare_csv "$before" "$out" "$REPORTS/compare-$RUN_ID.csv"
        if [[ -n $(pending_rollbacks) ]]; then
            echo "CANH BAO: con hen gio khoi phuc chua confirm: $(pending_rollbacks | paste -sd' ')" >&2
            return 2
        fi
    fi
    return "$rc"
}

cmd_remediate() {
    local id
    reset_results
    for id in ${1:-$(ordered_ids Automated)}; do fix_one "$id" auto; done
    summary
    export_csv "$REPORTS/remediation-$RUN_ID.csv"
    [[ -z $(pending_rollbacks) ]] || echo "Con hen gio khoi phuc: kiem SSH moi roi chay cis.sh confirm"
}

cmd_manual() {
    local mode=manual id ids
    reset_results
    [[ ${1:-} == --dry-run ]] && { mode=dry-run; shift; }
    if [[ $mode == manual ]] && ! need_approval CIS_APPROVE_MANUAL_FIX; then
        echo "$DETAIL: bat CIS_APPROVE_MANUAL_FIX=true (thu --dry-run truoc)" >&2
        return 2
    fi
    ids=${1:-$(rule_ids Manual)}
    for id in $ids; do fix_one "$id" "$mode"; done
    summary
    local name=manual; [[ $mode == dry-run ]] && name=manual-dry-run
    export_csv "$REPORTS/$name-$RUN_ID.csv"
}

main() {
    local cmd=${1:-}; shift || true
    need_root
    not_controller
    case $cmd in
        audit) cmd_audit audit "$@" ;;
        reaudit) cmd_audit reaudit "$@" ;;
        remediate) cmd_remediate "$@" ;;
        manual) cmd_manual "$@" ;;
        confirm) cancel_rollback; [[ -z $(pending_rollbacks) ]] ;;
        all)
            cmd_audit audit; cmd_remediate; cmd_manual
            if [[ -n $(pending_rollbacks) ]]; then
                echo "Dung truoc reaudit: kiem SSH moi tu controller, chay cis.sh confirm roi cis.sh reaudit"
                return 2
            fi
            RUN_ID="$(date +%Y%m%d-%H%M%S)-re" cmd_audit reaudit ;;
        *) sed -n '2,8p' "$0"; return 2 ;;
    esac
}

main "$@"
