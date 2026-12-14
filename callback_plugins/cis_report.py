#!/usr/bin/env python3
# =============================================================================
# cis_report.py - Callback plugin cua Ansible + cong cu dong lenh kiem tra bao cao
# Vai tro 1 (stdout callback, bat bang ANSIBLE_STDOUT_CALLBACK=cis_report):
#   thay cach Ansible in ket qua: chi in dong [PASS]/[FAIL]/[ERROR]/... cua tung rule
#   co mau, va GOM ket qua co cau truc tu task 'Record CIS structured result'
#   (roles/common) thanh 1 file JSON bao cao.
# Vai tro 2 (chay tay: python3 cis_report.py --init-report/--mark-interrupted/
#   --validate-report): tao bao cao 'chua hoan tat' truoc khi chay, danh dau bi ngat,
#   va quyet dinh ma thoat cuoi cung (cis_controller_commands.sh goi).
# Nguyen tac TOAN VEN: bao cao chi 'complete' khi du MOI rule mong doi, khong trung,
# khong trang thai la, khong loi task ngoai y muon -> tranh bao cao sai la dat.
# =============================================================================
"""CIS Benchmark stdout callback, aggregator, and report validator."""

# Thu vien chuan; Ansible la tuy chon (khi chay doc lap/test thi dung lop thay the ben duoi)
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    from ansible.plugins.callback import CallbackBase
    from ansible.utils.color import stringc

    HAS_ANSIBLE = True
# Khong co Ansible (chay CLI/test): tao lop CallbackBase gia chi co ham display = print
except ImportError:  # pragma: no cover - standalone test/CLI fallback
    HAS_ANSIBLE = False

    class _DisplayFallback:
        def display(
            self,
            msg: str,
            color: str | None = None,
            stderr: bool = False,
            screen_only: bool = False,
            log_only: bool = False,
        ) -> None:
            stream = sys.stderr if stderr else sys.stdout
            print(msg, file=stream)

    class CallbackBase:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._display = _DisplayFallback()

    def stringc(text: str, color: str, wrap_nonvisible_chars: bool = False) -> str:
        return text


# Mo ta plugin theo chuan Ansible
DOCUMENTATION = r"""
callback: cis_report
type: stdout
short_description: Display, aggregate, and validate CIS Benchmark results
"""

# Cac trang thai hop le:
#   audit/re_audit: rule tu dong PASS/FAIL/ERROR; rule thu cong them PENDING (chua danh gia)
#   remediation (canonical): ALREADY_COMPLIANT (da dat tu dau), SKIPPED (bo qua co ly do,
#     vd chua phe duyet), FIXED (da sua va verify dat), FAILED (sua xong van chua dat), ERROR
#   legacy: ten cu SKIP/FIXED/FAILED/ERROR de tuong thich
VALID_ACTIONS = ("audit", "re_audit", "remediation")

AUDIT_AUTOMATED_STATUSES = ("PASS", "FAIL", "ERROR")
AUDIT_MANUAL_STATUSES = ("PASS", "FAIL", "ERROR", "PENDING")

REMEDIATION_CANONICAL_STATUSES = (
    "ALREADY_COMPLIANT",
    "SKIPPED",
    "FIXED",
    "FAILED",
    "ERROR",
)

REMEDIATION_CANONICAL_TO_LEGACY = {
    "ALREADY_COMPLIANT": "SKIP",
    "SKIPPED": "SKIP",
    "FIXED": "FIXED",
    "FAILED": "FAILED",
    "ERROR": "ERROR",
}

REMEDIATION_LEGACY_STATUSES = ("SKIP", "FIXED", "FAILED", "ERROR")

# Cac task 'cong thoat' CO Y fail de playbook tra ma loi khi ket qua xau -> khong tinh la loi task
INTENTIONAL_EXIT_GATE_TASK_SUFFIXES = (
    "Validate CIS audit execution",
    "Validate CIS remediation execution outcome",
    "Validate CIS report completeness",
    "Validate CIS remediation report completeness",
)

# Regex doc dong hien thi: '[TRANG_THAI] noi dung' va ma rule dang 1.2.3
_TOKEN_RE = re.compile(r"^\[([A-Z_]+)\]\s*(.*)$")
_RULE_ID_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)+)\b(?:\s+(.*))?$")


# make_result_key: khoa duy nhat run_id|host|rule|action -> phat hien ket qua trung
def make_result_key(run_id: str, host: str, rule_id: str, action: str) -> str:
    """Build deterministic composite key for one rule execution."""
    r = str(run_id or "").strip()
    h = str(host or "").strip()
    rid = str(rule_id or "").strip()
    act = str(action or "").strip()
    if not r or not h or not rid or not act:
        raise ValueError(
            f"Composite key requires non-empty run_id, host, rule_id, action; got {(r, h, rid, act)}"
        )
    return f"{r}|{h}|{rid}|{act}"


# normalize_status: kiem tra trang thai co hop le voi loai action/rule, chuan hoa
# ve cap (legacy, canonical, reason); sai -> ValueError (bi ghi vao loi toan ven)
def normalize_status(
    action: str,
    rule_type: str,
    status: str | None = None,
    canonical_status: str | None = None,
    reason: str = "",
    initial_status: str | None = None,
) -> tuple[str, str, str]:
    """Validate and normalize (legacy_status, canonical_status, reason)."""
    act = str(action or "").strip()
    rtype = str(rule_type or "").strip()
    leg = str(status or "").strip()
    canon = str(canonical_status or "").strip()
    rsn = str(reason or "").strip()
    init_st = str(initial_status or "").strip()

    if act not in VALID_ACTIONS:
        raise ValueError(f"Unknown CIS action: {act!r}")

    if rtype not in ("Automated", "Manual"):
        raise ValueError(f"Unknown CIS rule type: {rtype!r}")

    if act in ("audit", "re_audit"):
        allowed = (
            AUDIT_AUTOMATED_STATUSES
            if rtype == "Automated"
            else AUDIT_MANUAL_STATUSES
        )
        effective = canon or leg
        if effective not in allowed:
            raise ValueError(
                f"Invalid {rtype} {act} status {effective!r}; expected one of {allowed}"
            )
        if leg and canon and leg != canon:
            raise ValueError(
                f"Mismatched audit status {leg!r} vs canonical {canon!r}"
            )
        return effective, effective, rsn

    # Remediation
    if rtype != "Automated":
        raise ValueError("Remediation records must have rule_type='Automated'")

    if canon:
        if canon not in REMEDIATION_CANONICAL_STATUSES:
            raise ValueError(f"Unknown remediation canonical status: {canon!r}")
        expected_leg = REMEDIATION_CANONICAL_TO_LEGACY[canon]
        if leg and leg != expected_leg:
            raise ValueError(
                f"Legacy status {leg!r} does not match canonical status {canon!r} ({expected_leg!r})"
            )
        if canon == "SKIPPED" and not rsn:
            raise ValueError("Canonical status SKIPPED requires a non-empty reason")
        if canon == "ALREADY_COMPLIANT" and not rsn:
            rsn = "already_compliant"
        return expected_leg, canon, rsn

    if leg not in REMEDIATION_LEGACY_STATUSES:
        raise ValueError(f"Unknown remediation legacy status: {leg!r}")

    if leg == "SKIP":
        if rsn and rsn != "already_compliant" and init_st != "PASS":
            return "SKIP", "SKIPPED", rsn
        return "SKIP", "ALREADY_COMPLIANT", rsn or "already_compliant"

    return leg, leg, rsn


# classify_remediation_outcome: phan loai ket qua remediation theo thu tu uu tien:
#   loi task -> ERROR; ban dau PASS -> ALREADY_COMPLIANT; check ban dau loi -> ERROR;
#   co ly do bo qua -> SKIPPED; script sua loi (rc != 0) -> ERROR;
#   check lai loi -> ERROR; can verify bo sung ma that bai -> ERROR;
#   check lai PASS -> FIXED; con lai -> FAILED
def classify_remediation_outcome(
    initial_status: str,
    final_status: str | None = None,
    fix_rc: int | None = None,
    fix_failed: bool = False,
    fix_skipped: bool = False,
    task_error: bool = False,
    task_error_msg: str = "",
    skip_reason: str = "",
    post_verify_required: bool = False,
    post_verify_rc: int | None = None,
    post_verify_failed: bool = False,
    post_verify_skipped: bool = False,
) -> tuple[str, str, str]:
    """Classify remediation outcome with strict priority: execution error beats re-audit."""
    init_st = str(initial_status or "").strip()
    fin_st = str(final_status or "").strip()
    rsn_err = str(task_error_msg or "").strip()
    skip_rsn = str(skip_reason or "").strip()

    if task_error:
        return "ERROR", "ERROR", rsn_err or "task_execution_error"

    if init_st == "PASS":
        return "SKIP", "ALREADY_COMPLIANT", "already_compliant"

    if init_st not in ("PASS", "FAIL"):
        if init_st == "ERROR":
            return "ERROR", "ERROR", "initial_check_error"
        return "ERROR", "ERROR", f"invalid_initial_status:{init_st or 'EMPTY'}"

    if skip_rsn:
        return "SKIP", "SKIPPED", skip_rsn

    if fix_failed or fix_skipped or fix_rc is None or int(fix_rc) != 0:
        rc_val = -1 if fix_rc is None else int(fix_rc)
        return "ERROR", "ERROR", f"remediation_execution_error:rc={rc_val}"

    if fin_st not in ("PASS", "FAIL"):
        if fin_st == "ERROR":
            return "ERROR", "ERROR", "post_check_error"
        return "ERROR", "ERROR", f"invalid_post_check_status:{fin_st or 'EMPTY'}"

    if (
        post_verify_required
        and fin_st == "PASS"
        and (
            post_verify_skipped
            or post_verify_failed
            or post_verify_rc is None
            or int(post_verify_rc) != 0
        )
    ):
        vrc = -1 if post_verify_rc is None else int(post_verify_rc)
        return "ERROR", "ERROR", f"post_verify_error:rc={vrc}"

    if fin_st == "PASS":
        return "FIXED", "FIXED", "verified_compliant"

    return "FAILED", "FAILED", "post_check_still_fail"


# atomic_write_json: ghi file tam roi os.replace -> khong bao gio co file JSON do dang
def atomic_write_json(path: str | Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON payload to disk."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".cis-report-", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=False)
            handle.write("\n")
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# init_report_file: tao bao cao mo dau o trang thai CHUA HOAN TAT (complete=False).
# Neu playbook chet giua chung, bao cao van bao 'chua xong' thay vi trong rong
def init_report_file(
    path: str | Path,
    run_id: str,
    action: str,
    target: str = "",
    member: str = "all",
) -> dict[str, Any]:
    """Create initial incomplete sentinel report before running playbook."""
    payload: dict[str, Any] = {
        "run_id": run_id,
        "action": action,
        "target": target,
        "member": member,
        "complete": False,
        "interrupted": False,
        "signal": "",
        "should_fail_exit": True,
        "integrity_errors": ["run_not_completed"],
        "counts": {},
        "records": [],
    }
    atomic_write_json(path, payload)
    return payload


# mark_report_interrupted: danh dau bao cao bi ngat (Ctrl+C / kill)
def mark_report_interrupted(
    path: str | Path,
    run_id: str = "",
    action: str = "",
    signal_name: str = "SIGINT",
) -> dict[str, Any]:
    """Mark an existing or new report file as interrupted and incomplete."""
    target = Path(path)
    existing: dict[str, Any] = {}
    if target.is_file():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, json.JSONDecodeError):
            existing = {}

    errors = list(existing.get("integrity_errors", []))
    marker = f"interrupted_by_{signal_name}"
    if marker not in errors:
        errors.append(marker)

    payload: dict[str, Any] = {
        **existing,
        "run_id": run_id or existing.get("run_id", ""),
        "action": action or existing.get("action", ""),
        "complete": False,
        "interrupted": True,
        "signal": signal_name,
        "should_fail_exit": True,
        "integrity_errors": errors,
    }
    atomic_write_json(target, payload)
    return payload


# validate_report_exit_code: quyet dinh ma thoat cuoi:
#   thieu/hong/bi ngat/chua hoan tat -> loi;
#   remediation co FAILED/ERROR -> loi; audit co ERROR -> loi;
#   (audit co FAIL van la 0: FAIL la ket qua do luong, khong phai loi chuong trinh)
#   cuoi cung theo ma thoat cua ansible-playbook
def validate_report_exit_code(
    report_path: str | Path,
    action: str,
    playbook_rc: int,
) -> tuple[int, list[str]]:
    """Evaluate final wrapper exit code from report JSON and playbook exit code."""
    messages: list[str] = []
    path = Path(report_path)

    if action not in VALID_ACTIONS:
        messages.append(f"[ERROR] Invalid CIS action for report validation: {action}")
        return (playbook_rc if playbook_rc != 0 else 1), messages

    if not path.is_file():
        messages.append(f"[INCOMPLETE] Missing CIS report file: {path}")
        return (playbook_rc if playbook_rc != 0 else 1), messages

    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        messages.append(f"[INCOMPLETE] Unreadable CIS report JSON: {exc}")
        return (playbook_rc if playbook_rc != 0 else 1), messages

    if not isinstance(report, dict):
        messages.append("[INCOMPLETE] Invalid CIS report root type")
        return (playbook_rc if playbook_rc != 0 else 1), messages

    if report.get("interrupted"):
        sig = report.get("signal") or "SIGNAL"
        messages.append(
            f"[INCOMPLETE] CIS {action} run was interrupted ({sig}); report marked incomplete."
        )
        return (playbook_rc if playbook_rc != 0 else 1), messages

    if not report.get("complete"):
        reasons = report.get("integrity_errors") or ["incomplete_report"]
        messages.append(
            f"[INCOMPLETE] CIS {action} report is incomplete: {', '.join(map(str, reasons))}"
        )
        return (playbook_rc if playbook_rc != 0 else 1), messages

    counts = report.get("counts", {})
    if action == "remediation":
        failed_count = int(counts.get("FAILED", 0))
        error_count = int(counts.get("ERROR", 0))
        if failed_count > 0 or error_count > 0 or report.get("should_fail_exit"):
            messages.append(
                f"[ERROR] CIS remediation completed with FAILED={failed_count}, ERROR={error_count}"
            )
            return (playbook_rc if playbook_rc != 0 else 1), messages
    else:
        error_count = int(counts.get("ERROR", 0))
        if error_count > 0 or report.get("should_fail_exit"):
            messages.append(
                f"[ERROR] CIS {action} completed with ERROR={error_count}"
            )
            return (playbook_rc if playbook_rc != 0 else 1), messages

    if playbook_rc != 0:
        messages.append(f"[ERROR] Ansible exited with code {playbook_rc}")
        return playbook_rc, messages

    return 0, messages


# CISReportAggregator: bo gom ket qua trong bo nho trong luc playbook chay
class CISReportAggregator:
    """In-memory aggregator enforcing completeness, uniqueness, and status contracts."""

    def __init__(
        self,
        run_id: str = "",
        action: str = "",
        report_json: str = "",
    ) -> None:
        self.run_id = str(run_id or "").strip()
        self.action = str(action or "").strip()
        self.report_json = str(report_json or "").strip()

        self.metadata_by_host: dict[str, dict[str, Any]] = {}
        self.records_by_key: dict[str, dict[str, Any]] = {}
        self.structured_rule_hosts: set[tuple[str, str]] = set()
        self.display_seen_keys: set[tuple[str, str, str]] = set()

        self.duplicates: list[dict[str, Any]] = []
        self.unknown_statuses: list[dict[str, Any]] = []
        self.task_errors: list[dict[str, Any]] = []
        self.exit_gate_failures: list[dict[str, Any]] = []
        self.unreachable_hosts: dict[str, str] = {}
        self.summary_state: dict[str, dict[str, Any]] = {}

    # record_metadata: luu thong tin lan chay cua host (run_id, action, danh sach rule mong doi)
    def record_metadata(self, host: str, payload: Any) -> None:
        if not isinstance(payload, dict):
            return
        host_name = str(payload.get("host") or host or "").strip()
        if not host_name:
            return
        if payload.get("run_id") and not self.run_id:
            self.run_id = str(payload["run_id"]).strip()
        if payload.get("action") and not self.action:
            self.action = str(payload["action"]).strip()
        if payload.get("report_json") and not self.report_json:
            self.report_json = str(payload["report_json"]).strip()
        self.metadata_by_host[host_name] = dict(payload)

    # record_structured_result: nhan 1 ket qua co cau truc cua 1 rule, kiem tra hop le,
    # chuan hoa trang thai, phat hien trung khoa, luu vao records_by_key
    def record_structured_result(self, host: str, payload: Any) -> None:
        if not isinstance(payload, dict):
            self.unknown_statuses.append(
                {
                    "host": host,
                    "source": "structured",
                    "error": "Structured result payload is not a mapping",
                }
            )
            return

        host_name = str(payload.get("host") or host or "").strip()
        meta = self.metadata_by_host.get(host_name, {})
        run_id = str(payload.get("run_id") or meta.get("run_id") or self.run_id or "default").strip()
        action = str(payload.get("action") or meta.get("action") or self.action or "audit").strip()
        rule_id = str(payload.get("id") or "").strip()
        rule_name = str(payload.get("name") or "").strip()
        rule_type = str(payload.get("type") or "").strip()
        raw_status = str(payload.get("status") or "").strip()
        raw_canon = str(payload.get("canonical_status") or "").strip()
        reason = str(payload.get("reason") or "").strip()
        init_st = str(payload.get("initial_status") or "").strip()

        if not self.run_id and run_id:
            self.run_id = run_id
        if not self.action and action:
            self.action = action

        try:
            key = make_result_key(run_id, host_name, rule_id, action)
            leg, canon, norm_reason = normalize_status(
                action=action,
                rule_type=rule_type,
                status=raw_status,
                canonical_status=raw_canon or None,
                reason=reason,
                initial_status=init_st or None,
            )
        except ValueError as exc:
            self.unknown_statuses.append(
                {
                    "host": host_name,
                    "id": rule_id,
                    "status": raw_status,
                    "canonical_status": raw_canon,
                    "source": "structured",
                    "error": str(exc),
                }
            )
            return

        if key in self.records_by_key:
            self.duplicates.append(
                {"key": key, "host": host_name, "id": rule_id, "action": action}
            )
            return

        normalized = dict(payload)
        normalized.update(
            {
                "key": key,
                "run_id": run_id,
                "host": host_name,
                "id": rule_id,
                "name": rule_name,
                "type": rule_type,
                "action": action,
                "status": leg,
                "canonical_status": canon,
                "reason": norm_reason,
            }
        )
        self.records_by_key[key] = normalized
        self.structured_rule_hosts.add((host_name, rule_id))

    # observe_display_message: doc dong hien thi '[STATUS] rule ...'; kiem tra token hop le
    # va dung lam du phong neu rule khong gui ket qua co cau truc
    def observe_display_message(
        self,
        host: str,
        task_name: str,
        message: str,
    ) -> None:
        """Validate display token and fall back when structured records were not emitted."""
        text = " ".join(str(message or "").split())
        if not text:
            return

        match = _TOKEN_RE.match(text)
        if not match:
            self.unknown_statuses.append(
                {
                    "host": host,
                    "task": task_name,
                    "message": text,
                    "source": "display",
                    "error": "Missing [STATUS] prefix",
                }
            )
            return

        token, rest = match.group(1), match.group(2).strip()
        is_remediation = task_name.endswith("Display CIS remediation result")
        is_manual = task_name.endswith("Display CIS manual result")

        if is_remediation:
            expected_action = "remediation"
            allowed = REMEDIATION_LEGACY_STATUSES
            rule_type = "Automated"
        elif is_manual:
            expected_action = self.action if self.action in ("audit", "re_audit") else "audit"
            allowed = AUDIT_MANUAL_STATUSES
            rule_type = "Manual"
        else:
            expected_action = self.action if self.action in ("audit", "re_audit") else "audit"
            allowed = AUDIT_AUTOMATED_STATUSES
            rule_type = "Automated"

        if token not in allowed:
            self.unknown_statuses.append(
                {
                    "host": host,
                    "task": task_name,
                    "status": token,
                    "source": "display",
                    "error": f"Unknown status token [{token}] for {task_name}",
                }
            )
            return

        id_match = _RULE_ID_RE.match(rest)
        if not id_match:
            return
        rule_id = id_match.group(1)
        rule_desc = (id_match.group(2) or f"CIS Rule {rule_id}").split("|", 1)[0].strip()

        if (host, rule_id) in self.structured_rule_hosts:
            return

        display_key = (host, rule_id, expected_action)
        if display_key in self.display_seen_keys:
            meta = self.metadata_by_host.get(host, {})
            run_id = str(meta.get("run_id") or self.run_id or "default").strip()
            self.duplicates.append(
                {
                    "key": make_result_key(run_id, host, rule_id, expected_action),
                    "host": host,
                    "id": rule_id,
                    "action": expected_action,
                }
            )
            return
        self.display_seen_keys.add(display_key)

        meta = self.metadata_by_host.get(host, {})
        run_id = str(meta.get("run_id") or self.run_id or "default").strip()
        action = str(meta.get("action") or self.action or expected_action).strip()
        reason = "already_compliant" if (is_remediation and token == "SKIP") else ""

        self.record_structured_result(
            host,
            {
                "run_id": run_id,
                "host": host,
                "id": rule_id,
                "name": rule_desc,
                "type": rule_type,
                "action": action,
                "status": token,
                "canonical_status": "ALREADY_COMPLIANT" if (is_remediation and token == "SKIP") else token,
                "reason": reason,
            },
        )

    # record_summary_state: luu trang thai tong ket cua host
    def record_summary_state(self, host: str, payload: Any) -> None:
        if not isinstance(payload, dict):
            return
        host_name = str(payload.get("host") or host or "").strip()
        if host_name:
            self.summary_state[host_name] = dict(payload)

    # record_task_failure: ghi task loi (bo qua ignore_errors; tach rieng cong thoat co y)
    def record_task_failure(
        self,
        host: str,
        task_name: str,
        msg: str,
        ignore_errors: bool = False,
    ) -> None:
        if ignore_errors:
            return
        entry = {"host": host, "task": task_name, "msg": str(msg or "Unknown error")}
        if any(task_name.endswith(suffix) for suffix in INTENTIONAL_EXIT_GATE_TASK_SUFFIXES):
            self.exit_gate_failures.append(entry)
            return
        self.task_errors.append(entry)

    # record_unreachable: ghi host khong SSH duoc
    def record_unreachable(self, host: str, msg: str) -> None:
        self.unreachable_hosts[host] = str(msg or "SSH connection failed")

    # finalize: chot bao cao:
    #   - host unreachable: tao ban ghi ERROR cho moi rule mong doi chua co ket qua
    #   - doi chieu du/thieu rule, trung, trang thai la, loi task -> integrity_errors
    #   - dem so luong tung trang thai, complete = khong co loi toan ven
    #   - ghi JSON (atomic)
    def finalize(self, write_json: bool = True) -> dict[str, Any]:
        action = self.action or "audit"
        run_id = self.run_id or "default"

        all_hosts = sorted(
            set(self.metadata_by_host.keys())
            | {rec["host"] for rec in self.records_by_key.values()}
            | set(self.unreachable_hosts.keys())
            | set(self.summary_state.keys())
            | {err["host"] for err in self.task_errors}
        )

        # Synthesize ERROR records for expected rules missing on unreachable hosts
        for host_name in all_hosts:
            if host_name not in self.unreachable_hosts:
                continue
            meta = self.metadata_by_host.get(host_name, {})
            host_run_id = str(meta.get("run_id") or run_id).strip()
            host_action = str(meta.get("action") or action).strip()
            expected_ids = [str(x).strip() for x in meta.get("expected_ids", []) if str(x).strip()]
            existing_ids = {
                rec["id"] for rec in self.records_by_key.values() if rec["host"] == host_name
            }
            for rid in expected_ids:
                if rid in existing_ids:
                    continue
                key = make_result_key(host_run_id, host_name, rid, host_action)
                leg, canon, rsn = normalize_status(
                    action=host_action,
                    rule_type="Automated",
                    canonical_status="ERROR",
                    reason="host_unreachable",
                )
                self.records_by_key[key] = {
                    "key": key,
                    "run_id": host_run_id,
                    "host": host_name,
                    "member": "unknown",
                    "id": rid,
                    "name": f"CIS Rule {rid}",
                    "type": "Automated",
                    "action": host_action,
                    "status": leg,
                    "canonical_status": canon,
                    "reason": rsn,
                    "synthesized": True,
                }

        records = list(self.records_by_key.values())
        integrity_errors: list[str] = []

        if self.duplicates:
            integrity_errors.append(f"duplicate_results:{len(self.duplicates)}")
        if self.unknown_statuses:
            integrity_errors.append(f"unknown_statuses:{len(self.unknown_statuses)}")
        if self.unreachable_hosts:
            integrity_errors.append(
                f"unreachable_hosts:{','.join(sorted(self.unreachable_hosts))}"
            )
        if self.task_errors:
            integrity_errors.append(f"task_errors:{len(self.task_errors)}")

        missing_by_host: dict[str, list[str]] = {}
        unexpected_by_host: dict[str, list[str]] = {}

        if not all_hosts:
            integrity_errors.append("no_hosts_executed")

        for host_name in all_hosts:
            meta = self.metadata_by_host.get(host_name, {})
            summary = self.summary_state.get(host_name, {})
            host_records = [rec for rec in records if rec["host"] == host_name]

            if summary.get("aborted"):
                reason = summary.get("aborted_reason") or "run_aborted"
                integrity_errors.append(f"{host_name}:aborted:{reason}")

            if host_name in self.metadata_by_host and host_name not in self.summary_state:
                integrity_errors.append(f"{host_name}:missing_summary")

            if summary and not summary.get("complete", False):
                integrity_errors.append(f"{host_name}:summary_incomplete")

            expected_ids = [str(x).strip() for x in meta.get("expected_ids", []) if str(x).strip()]
            actual_ids = [rec["id"] for rec in host_records]
            if expected_ids:
                missing = [rid for rid in expected_ids if rid not in actual_ids]
                unexpected = [rid for rid in actual_ids if rid not in expected_ids]
                if missing:
                    missing_by_host[host_name] = missing
                    integrity_errors.append(f"{host_name}:missing_ids:{','.join(missing)}")
                if unexpected:
                    unexpected_by_host[host_name] = unexpected
                    integrity_errors.append(f"{host_name}:unexpected_ids:{','.join(unexpected)}")
            else:
                expected_total = int(meta.get("expected_total", 0) or 0)
                if expected_total > 0 and len(host_records) != expected_total:
                    integrity_errors.append(
                        f"{host_name}:count_mismatch:expected={expected_total},actual={len(host_records)}"
                    )

        # Deduplicate integrity errors preserving order
        seen_err: set[str] = set()
        unique_errors: list[str] = []
        for err in integrity_errors:
            if err not in seen_err:
                seen_err.add(err)
                unique_errors.append(err)

        complete = len(unique_errors) == 0

        if action == "remediation":
            counts = {
                "total": len(records),
                "FIXED": sum(1 for r in records if r["canonical_status"] == "FIXED"),
                "ALREADY_COMPLIANT": sum(
                    1 for r in records if r["canonical_status"] == "ALREADY_COMPLIANT"
                ),
                "SKIPPED": sum(1 for r in records if r["canonical_status"] == "SKIPPED"),
                "SKIP": sum(1 for r in records if r["status"] == "SKIP"),
                "FAILED": sum(1 for r in records if r["canonical_status"] == "FAILED"),
                "ERROR": sum(1 for r in records if r["canonical_status"] == "ERROR"),
            }
            should_fail_exit = (
                not complete
                or counts["FAILED"] > 0
                or counts["ERROR"] > 0
            )
        else:
            counts = {
                "total": len(records),
                "automated": sum(1 for r in records if r["type"] == "Automated"),
                "manual": sum(1 for r in records if r["type"] == "Manual"),
                "PASS": sum(1 for r in records if r["status"] == "PASS"),
                "FAIL": sum(1 for r in records if r["status"] == "FAIL"),
                "ERROR": sum(1 for r in records if r["status"] == "ERROR"),
                "PENDING": sum(1 for r in records if r["status"] == "PENDING"),
            }
            should_fail_exit = not complete or counts["ERROR"] > 0

        report: dict[str, Any] = {
            "run_id": run_id,
            "action": action,
            "hosts": all_hosts,
            "complete": complete,
            "interrupted": False,
            "signal": "",
            "should_fail_exit": should_fail_exit,
            "integrity_errors": unique_errors,
            "duplicates": self.duplicates,
            "unknown_statuses": self.unknown_statuses,
            "task_errors": self.task_errors,
            "unreachable_hosts": self.unreachable_hosts,
            "missing_by_host": missing_by_host,
            "unexpected_by_host": unexpected_by_host,
            "counts": counts,
            "records": records,
        }

        if write_json and self.report_json:
            atomic_write_json(self.report_json, report)

        return report


# CallbackModule: plugin Ansible thuc su (CALLBACK_TYPE=stdout thay output mac dinh)
class CallbackModule(CallbackBase):
    """Ansible stdout callback plugin with reliable aggregation."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "cis_report"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.aggregator = CISReportAggregator(
            run_id=os.environ.get("CIS_RUN_ID", ""),
            action=os.environ.get("CIS_ACTION", ""),
            report_json=os.environ.get("CIS_REPORT_JSON", ""),
        )

    # Bat dau playbook: suy ra action tu ten file neu chua co bien moi truong
    def v2_playbook_on_start(self, playbook: Any) -> None:
        file_name = getattr(playbook, "_file_name", "") or ""
        base = os.path.basename(file_name)
        if not self.aggregator.action:
            if base == "remediation.yml":
                self.aggregator.action = "remediation"
            elif base == "re_audit.yml":
                self.aggregator.action = "re_audit"
            elif base == "audit.yml":
                self.aggregator.action = "audit"

    # Bat dau moi play: in tieu de
    def v2_playbook_on_play_start(self, play: Any) -> None:
        self._display.display(
            "\n========== {} ==========".format(play.get_name()),
            color="cyan",
        )

    # Task thanh cong: nhan dien task theo ten (cac task debug trong roles/common) de
    # ghi metadata / ket qua co cau truc / tong ket, va in dong ket qua co mau
    def v2_runner_on_ok(self, result: Any) -> None:
        task = result._task.get_name()
        data = result._result
        host = result._host.get_name()

        if task.endswith("Display CIS run metadata"):
            self.aggregator.record_metadata(host, data.get("msg"))
            return

        if task.endswith("Record CIS structured result"):
            self.aggregator.record_structured_result(host, data.get("msg"))
            return

        if task.endswith("Record CIS summary state"):
            self.aggregator.record_summary_state(host, data.get("msg"))
            return

        # Audit and Re-audit
        if task.endswith("Display CIS rule result"):
            message = " ".join(str(data.get("msg", "")).split())
            self.aggregator.observe_display_message(host, task, message)

            colors = {
                "[PASS]": "green",
                "[FAIL]": "red",
                "[ERROR]": "yellow",
            }
            status = message.split(" ", 1)[0]
            if status not in colors:
                self._display.display(message)
                return

            self._display.display(
                stringc(status, colors[status]) + message[len(status) :]
            )
            return

        # Remediation
        if task.endswith("Display CIS remediation result"):
            message = " ".join(str(data.get("msg", "")).split())
            self.aggregator.observe_display_message(host, task, message)

            colors = {
                "[SKIP]": "cyan",
                "[FIXED]": "green",
                "[FAILED]": "red",
                "[ERROR]": "yellow",
            }
            status = message.split(" ", 1)[0]
            self._display.display(
                stringc(status, colors.get(status, "white")) + message[len(status) :]
            )
            return

        # Manual
        if task.endswith("Display CIS manual result"):
            colors = {
                "[PASS]": "green",
                "[FAIL]": "red",
                "[ERROR]": "yellow",
                "[PENDING]": "cyan",
            }
            for entry in data.get("results", [data]):
                message = str(entry.get("msg", ""))
                if not message:
                    continue
                self.aggregator.observe_display_message(host, task, message)
                status = message.split(" ", 1)[0]
                self._display.display(
                    stringc(status, colors.get(status, "white")) + message[len(status) :]
                )
            return

        # Audit summary
        if task.endswith("Display CIS report summary"):
            self._display.display(
                "\n========== SUMMARY ==========",
                color="cyan",
            )
            for line in data.get("msg", []):
                self._display.display(str(line))
            return

        # Remediation summary
        if task.endswith("Display CIS remediation summary"):
            self._display.display(
                "\n========== REMEDIATION SUMMARY ==========",
                color="cyan",
            )
            for line in data.get("msg", []):
                self._display.display(str(line))
            return

    # Task loi: ghi nhan va in [TASK ERROR]
    def v2_runner_on_failed(self, result: Any, ignore_errors: bool = False) -> None:
        host = result._host.get_name()
        task_name = result._task.get_name()
        msg = result._result.get("msg", "Unknown error")
        self.aggregator.record_task_failure(
            host=host,
            task_name=task_name,
            msg=str(msg),
            ignore_errors=ignore_errors,
        )
        self._display.display(
            "[TASK ERROR] {} | {} | {}".format(host, task_name, msg),
            color="red",
        )

    # Mat ket noi host: ghi nhan va in [UNREACHABLE]
    def v2_runner_on_unreachable(self, result: Any) -> None:
        host = result._host.get_name()
        msg = result._result.get("msg", "SSH connection failed")
        self.aggregator.record_unreachable(host, str(msg))
        self._display.display(
            "[UNREACHABLE] {} | {}".format(host, msg),
            color="red",
        )

    # Ket thuc playbook: finalize + ghi JSON; bao cao chua hoan tat thi in canh bao do
    def v2_playbook_on_stats(self, stats: Any) -> None:
        report = self.aggregator.finalize(write_json=True)
        if not report.get("complete"):
            self._display.display(
                "\n========== INCOMPLETE REPORT ==========",
                color="red",
            )
            self._display.display(
                "[INCOMPLETE] {}".format(", ".join(report.get("integrity_errors", []))),
                color="red",
            )


# Phan dong lenh: 3 che do loai tru nhau --init-report / --mark-interrupted / --validate-report
def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CIS report initialization, interruption marking, and validation."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--init-report", help="Initialize sentinel JSON report at PATH.")
    mode.add_argument("--mark-interrupted", help="Mark JSON report at PATH interrupted.")
    mode.add_argument("--validate-report", help="Validate JSON report at PATH.")

    parser.add_argument("--run-id", default="", help="CIS run identifier.")
    parser.add_argument("--action", default="", help="CIS action (audit|re_audit|remediation).")
    parser.add_argument("--target", default="", help="Target inventory host name.")
    parser.add_argument("--member", default="all", help="Selected member scope.")
    parser.add_argument("--signal", default="SIGINT", help="Interrupt signal name.")
    parser.add_argument("--playbook-rc", type=int, default=0, help="Ansible exit code.")
    return parser


# main: thuc thi che do duoc chon, tra ve ma thoat
def main(argv: list[str] | None = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    if args.init_report:
        init_report_file(
            path=args.init_report,
            run_id=args.run_id,
            action=args.action,
            target=args.target,
            member=args.member,
        )
        return 0

    if args.mark_interrupted:
        mark_report_interrupted(
            path=args.mark_interrupted,
            run_id=args.run_id,
            action=args.action,
            signal_name=args.signal,
        )
        return 0

    rc, messages = validate_report_exit_code(
        report_path=args.validate_report,
        action=args.action,
        playbook_rc=args.playbook_rc,
    )
    for line in messages:
        print(line, file=sys.stderr if rc != 0 else sys.stdout)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
