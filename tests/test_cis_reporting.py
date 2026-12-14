#!/usr/bin/env python3
"""Automated regression tests for CIS audit/remediation reliability."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CALLBACK_DIR = REPO_ROOT / "callback_plugins"
if str(CALLBACK_DIR) not in sys.path:
    sys.path.insert(0, str(CALLBACK_DIR))

import cis_report  # noqa: E402


EXPECTED_REMEDIATION_RULES = {
    "member1": ["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.2.1.4", "1.5.2"],
    "member2": ["3.3.1.1", "3.3.1.2", "3.3.1.3", "4.1.4", "5.1.24"],
    "member3": ["5.4.3.1", "5.4.3.2", "7.1.1", "7.1.2", "7.1.3"],
    "member4": ["6.1.1.1.1", "6.1.2.1", "6.1.2.2", "6.1.2.8", "6.1.2.9"],
}


def _fake_result(host: str, task_name: str, result_dict: dict) -> SimpleNamespace:
    return SimpleNamespace(
        _host=SimpleNamespace(get_name=lambda: host),
        _task=SimpleNamespace(get_name=lambda: task_name),
        _result=result_dict,
    )


class StaticContractTests(unittest.TestCase):
    """Verify static YAML, playbook, role, and shell wrapper contracts."""

    def test_all_modified_yaml_files_parse(self) -> None:
        yaml_paths = [
            REPO_ROOT / "playbooks" / "audit.yml",
            REPO_ROOT / "playbooks" / "re_audit.yml",
            REPO_ROOT / "playbooks" / "remediation.yml",
            *(REPO_ROOT / "roles" / "common" / "defaults").glob("*.yml"),
            *(REPO_ROOT / "roles" / "common" / "tasks").glob("*.yml"),
        ]
        for member, rules in EXPECTED_REMEDIATION_RULES.items():
            for rule_id in rules:
                yaml_paths.append(
                    REPO_ROOT / "roles" / member / "tasks" / "rules" / f"{rule_id}_remediation.yml"
                )

        for path in yaml_paths:
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                self.assertTrue(path.is_file(), f"Missing YAML file: {path}")
                raw = path.read_bytes()
                self.assertNotIn(b"\r", raw, f"CRLF found in {path}")
                parsed = yaml.safe_load(raw.decode("utf-8"))
                self.assertIsNotNone(parsed)

    def test_playbooks_use_block_rescue_always_and_action_contract(self) -> None:
        audit_data = yaml.safe_load((REPO_ROOT / "playbooks" / "audit.yml").read_text(encoding="utf-8"))
        audit_play = audit_data[0]
        self.assertNotIn("cis_action", audit_play.get("vars", {}))
        audit_task = audit_play["tasks"][0]
        self.assertIn("block", audit_task)
        self.assertIn("rescue", audit_task)
        self.assertIn("always", audit_task)
        self.assertEqual(
            audit_task["always"][0]["ansible.builtin.include_role"]["tasks_from"],
            "summary",
        )

        reaudit_data = yaml.safe_load(
            (REPO_ROOT / "playbooks" / "re_audit.yml").read_text(encoding="utf-8")
        )
        self.assertEqual(reaudit_data[0]["ansible.builtin.import_playbook"], "audit.yml")
        self.assertEqual(reaudit_data[0]["vars"]["cis_action"], "re_audit")

        rem_data = yaml.safe_load(
            (REPO_ROOT / "playbooks" / "remediation.yml").read_text(encoding="utf-8")
        )
        rem_play = rem_data[0]
        self.assertEqual(rem_play["vars"]["cis_action"], "remediation")
        rem_task = rem_play["tasks"][0]
        self.assertIn("block", rem_task)
        self.assertIn("rescue", rem_task)
        self.assertIn("always", rem_task)
        self.assertEqual(
            rem_task["always"][0]["ansible.builtin.include_role"]["tasks_from"],
            "summary_remediation",
        )
        loop_expr = rem_task["block"][1]["loop"]
        self.assertIn("['member1', 'member3', 'member4', 'member2']", loop_expr)

    def test_all_20_remediation_rules_route_through_common_report_remediation(self) -> None:
        total_checked = 0
        for member, rules in EXPECTED_REMEDIATION_RULES.items():
            for rule_id in rules:
                total_checked += 1
                path = REPO_ROOT / "roles" / member / "tasks" / "rules" / f"{rule_id}_remediation.yml"
                with self.subTest(member=member, rule=rule_id):
                    text = path.read_text(encoding="utf-8")
                    self.assertNotIn("Display CIS remediation result", text)
                    data = yaml.safe_load(text)
                    self.assertIsInstance(data, list)
                    self.assertEqual(len(data), 1)
                    top = data[0]
                    self.assertIn("block", top)
                    self.assertIn("rescue", top)
                    self.assertIn("always", top)
                    always_tasks = top["always"]
                    self.assertEqual(len(always_tasks), 1)
                    role_call = always_tasks[0]["ansible.builtin.include_role"]
                    self.assertEqual(role_call["name"], "common")
                    self.assertEqual(role_call["tasks_from"], "report_remediation")
                    self.assertEqual(always_tasks[0]["vars"]["cis_remediation_rule_id"], rule_id)

        self.assertEqual(total_checked, 20)

    def test_unapproved_remediation_is_skipped_not_run(self) -> None:
        approval_rules = {
            ("member2", "4.1.4"): "member2_ufw_outgoing_approved",
            ("member2", "5.1.24"): "member2_sshd_listen_approved",
            ("member4", "6.1.2.9"): "member4_tls_approved",
        }
        for (member, rule_id), approval_var in approval_rules.items():
            with self.subTest(rule=rule_id):
                path = REPO_ROOT / "roles" / member / "tasks" / "rules" / f"{rule_id}_remediation.yml"
                top = yaml.safe_load(path.read_text(encoding="utf-8"))[0]
                script_task = next(t for t in top["block"] if "ansible.builtin.script" in t)
                self.assertIn(f"{approval_var} | default(false) | bool", script_task["when"])
                report_vars = top["always"][0]["vars"]
                skip_expr = report_vars["cis_remediation_skip_reason"]
                self.assertIn("'not_approved'", skip_expr)
                self.assertIn(approval_var, skip_expr)

    def test_controller_deploy_ships_files_used_on_controller(self) -> None:
        tasks = yaml.safe_load(
            (REPO_ROOT / "roles" / "setup_controller" / "tasks" / "deploy_code.yml").read_text(encoding="utf-8")
        )
        package = next(
            t for t in tasks[1]["block"] if t.get("name") == "Package CIS source code"
        )
        argv = package["ansible.builtin.command"]["argv"]
        shipped = argv[argv.index("-C") + 2 :]
        for path in shipped:
            with self.subTest(path=path):
                self.assertTrue((REPO_ROOT / path).exists())
        # validate_members.yml and manual.py read controls.csv on the controller,
        # and README section 10 runs evidence, manual remediation and manual.py there.
        for required in (
            "controls.csv",
            "playbooks/evidence.yml",
            "playbooks/manual_remediation.yml",
            "scripts/manual.py",
        ):
            self.assertIn(required, shipped)

    def test_special_rule_hooks_preserved(self) -> None:
        txt_414 = (
            REPO_ROOT / "roles" / "member2" / "tasks" / "rules" / "4.1.4_remediation.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("CIS_UFW_OUTGOING_APPROVED", txt_414)
        self.assertIn("become: true", txt_414)

        txt_5124 = (
            REPO_ROOT / "roles" / "member2" / "tasks" / "rules" / "5.1.24_remediation.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("CIS_SSHD_LISTEN_ADDRESS", txt_5124)
        self.assertIn("../confirm-management.yml", txt_5124)
        helper = (REPO_ROOT / "roles/member2/tasks/confirm-management.yml").read_text()
        self.assertIn("verify_and_cancel_rollback.sh", helper)
        self.assertIn("StrictHostKeyChecking=yes", helper)
        self.assertIn("CIS_VERIFY_REQUIRE_TLS=true", helper)
        self.assertIn("cis_remediation_post_verify_required: true", txt_5124)

        txt_6129 = (
            REPO_ROOT / "roles" / "member4" / "tasks" / "rules" / "6.1.2.9_remediation.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("CIS_TLS_APPROVED", txt_6129)
        self.assertIn("become: true", txt_6129)

    def test_common_reporters_delegate_to_record_result(self) -> None:
        for fname in ("report.yml", "manual.yml", "report_remediation.yml"):
            txt = (REPO_ROOT / "roles" / "common" / "tasks" / fname).read_text(encoding="utf-8")
            self.assertIn("record_result.yml", txt)

    def test_wrapper_script_reliability_markers_and_lf_only(self) -> None:
        raw = (REPO_ROOT / "scripts" / "cis_controller_commands.sh").read_bytes()
        self.assertNotIn(b"\r", raw)
        txt = raw.decode("utf-8")
        self.assertIn("set -euo pipefail", txt)
        self.assertIn("handle_interrupt", txt)
        self.assertIn("--init-report", txt)
        self.assertIn("--mark-interrupted", txt)
        self.assertIn("--validate-report", txt)
        self.assertIn("tee", txt)


class StatusAndClassificationTests(unittest.TestCase):
    """Verify status normalization, legacy mapping, and remediation priority."""

    def test_audit_status_normalization(self) -> None:
        for status in ("PASS", "FAIL", "ERROR"):
            self.assertEqual(
                cis_report.normalize_status("audit", "Automated", status=status),
                (status, status, ""),
            )
        for status in ("PASS", "FAIL", "ERROR", "PENDING"):
            self.assertEqual(
                cis_report.normalize_status("re_audit", "Manual", status=status),
                (status, status, ""),
            )
        with self.assertRaises(ValueError):
            cis_report.normalize_status("audit", "Automated", status="PENDING")
        with self.assertRaises(ValueError):
            cis_report.normalize_status("audit", "Automated", status="FIXED")

    def test_remediation_canonical_and_legacy_mapping(self) -> None:
        self.assertEqual(
            cis_report.normalize_status("remediation", "Automated", canonical_status="ALREADY_COMPLIANT"),
            ("SKIP", "ALREADY_COMPLIANT", "already_compliant"),
        )
        self.assertEqual(
            cis_report.normalize_status(
                "remediation",
                "Automated",
                canonical_status="SKIPPED",
                reason="unapproved",
            ),
            ("SKIP", "SKIPPED", "unapproved"),
        )
        with self.assertRaises(ValueError):
            cis_report.normalize_status("remediation", "Automated", canonical_status="SKIPPED")

        # Legacy SKIP distinguishes ALREADY_COMPLIANT vs SKIPPED with reason
        self.assertEqual(
            cis_report.normalize_status(
                "remediation", "Automated", status="SKIP", initial_status="PASS"
            ),
            ("SKIP", "ALREADY_COMPLIANT", "already_compliant"),
        )
        self.assertEqual(
            cis_report.normalize_status(
                "remediation",
                "Automated",
                status="SKIP",
                initial_status="FAIL",
                reason="manual_approval_required",
            ),
            ("SKIP", "SKIPPED", "manual_approval_required"),
        )

    def test_remediation_classification_priority_execution_error_beats_reaudit(self) -> None:
        self.assertEqual(
            cis_report.classify_remediation_outcome("PASS"),
            ("SKIP", "ALREADY_COMPLIANT", "already_compliant"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", "PASS", fix_rc=0),
            ("FIXED", "FIXED", "verified_compliant"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", "FAIL", fix_rc=0),
            ("FAILED", "FAILED", "post_check_still_fail"),
        )
        # 4.1.4 style failure: rc=2 with final=FAIL must be ERROR, not FAILED
        leg, canon, reason = cis_report.classify_remediation_outcome("FAIL", "FAIL", fix_rc=2)
        self.assertEqual((leg, canon), ("ERROR", "ERROR"))
        self.assertIn("rc=2", reason)

        # Execution error MUST beat re-audit PASS
        leg, canon, reason = cis_report.classify_remediation_outcome("FAIL", "PASS", fix_rc=2)
        self.assertEqual((leg, canon), ("ERROR", "ERROR"))
        self.assertIn("rc=2", reason)

        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", "PASS", fix_rc=0, fix_failed=True)[:2],
            ("ERROR", "ERROR"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", "PASS", fix_rc=0, fix_skipped=True)[:2],
            ("ERROR", "ERROR"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", "ERROR", fix_rc=0)[:2],
            ("ERROR", "ERROR"),
        )
        # 5.1.24 post-verify SSH confirmation gate
        self.assertEqual(
            cis_report.classify_remediation_outcome(
                "FAIL", "PASS", fix_rc=0, post_verify_required=True, post_verify_rc=255
            )[:2],
            ("ERROR", "ERROR"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome(
                "FAIL", "PASS", fix_rc=0, post_verify_required=True, post_verify_rc=0
            ),
            ("FIXED", "FIXED", "verified_compliant"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("ERROR", "PASS", fix_rc=0)[:2],
            ("ERROR", "ERROR"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", "PASS", fix_rc=0, task_error=True)[:2],
            ("ERROR", "ERROR"),
        )
        self.assertEqual(
            cis_report.classify_remediation_outcome("FAIL", skip_reason="policy_excluded"),
            ("SKIP", "SKIPPED", "policy_excluded"),
        )


class AggregatorAndValidatorTests(unittest.TestCase):
    """Verify aggregation integrity, callback behavior, and exit-code checks."""

    def test_composite_key_uniqueness_and_duplicate_rejection(self) -> None:
        agg = cis_report.CISReportAggregator(run_id="run-1", action="audit")
        agg.record_metadata(
            "cis-victim",
            {
                "run_id": "run-1",
                "host": "cis-victim",
                "action": "audit",
                "expected_ids": ["1.1.1.1"],
            },
        )
        rec = {
            "run_id": "run-1",
            "host": "cis-victim",
            "member": "member1",
            "id": "1.1.1.1",
            "name": "Ensure cramfs",
            "type": "Automated",
            "action": "audit",
            "status": "PASS",
            "canonical_status": "PASS",
            "reason": "",
        }
        agg.record_structured_result("cis-victim", rec)
        agg.record_structured_result("cis-victim", rec)
        agg.record_summary_state("cis-victim", {"host": "cis-victim", "complete": True})
        report = agg.finalize(write_json=False)
        self.assertEqual(len(report["duplicates"]), 1)
        self.assertFalse(report["complete"])
        self.assertTrue(report["should_fail_exit"])

        # Same rule ID across different action/host/run_id is distinct
        k1 = cis_report.make_result_key("run-1", "cis-victim", "1.1.1.1", "audit")
        k2 = cis_report.make_result_key("run-1", "cis-victim", "1.1.1.1", "remediation")
        k3 = cis_report.make_result_key("run-2", "cis-victim", "1.1.1.1", "audit")
        k4 = cis_report.make_result_key("run-1", "cis-victim-2", "1.1.1.1", "audit")
        self.assertEqual(len({k1, k2, k3, k4}), 4)

    def test_missing_rule_and_unknown_display_status_rejected(self) -> None:
        agg = cis_report.CISReportAggregator(run_id="run-2", action="audit")
        agg.record_metadata(
            "cis-victim",
            {
                "run_id": "run-2",
                "host": "cis-victim",
                "action": "audit",
                "expected_ids": ["1.1.1.1", "1.2.1.4"],
            },
        )
        agg.record_structured_result(
            "cis-victim",
            {
                "run_id": "run-2",
                "host": "cis-victim",
                "id": "1.1.1.1",
                "name": "Ensure cramfs",
                "type": "Automated",
                "action": "audit",
                "status": "PASS",
                "canonical_status": "PASS",
            },
        )
        agg.observe_display_message("cis-victim", "Display CIS rule result", "[BOGUS] 1.2.1.4 test")
        agg.record_summary_state("cis-victim", {"host": "cis-victim", "complete": False})
        report = agg.finalize(write_json=False)
        self.assertFalse(report["complete"])
        self.assertEqual(report["missing_by_host"], {"cis-victim": ["1.2.1.4"]})
        self.assertEqual(len(report["unknown_statuses"]), 1)
        self.assertTrue(report["should_fail_exit"])

    def test_audit_and_remediation_exit_code_policies(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # Audit with policy FAIL + PENDING and zero ERROR -> exit 0
            audit_json = tmp / "audit.json"
            agg_audit = cis_report.CISReportAggregator(
                run_id="r-audit", action="audit", report_json=str(audit_json)
            )
            agg_audit.record_metadata(
                "v1",
                {"run_id": "r-audit", "host": "v1", "action": "audit", "expected_ids": ["1.1.1.1", "1.2.2.1"]},
            )
            agg_audit.record_structured_result(
                "v1",
                {
                    "run_id": "r-audit",
                    "host": "v1",
                    "id": "1.1.1.1",
                    "name": "Rule 1",
                    "type": "Automated",
                    "action": "audit",
                    "status": "FAIL",
                    "canonical_status": "FAIL",
                },
            )
            agg_audit.record_structured_result(
                "v1",
                {
                    "run_id": "r-audit",
                    "host": "v1",
                    "id": "1.2.2.1",
                    "name": "Rule 2",
                    "type": "Manual",
                    "action": "audit",
                    "status": "PENDING",
                    "canonical_status": "PENDING",
                },
            )
            agg_audit.record_summary_state("v1", {"host": "v1", "complete": True})
            agg_audit.finalize(write_json=True)
            rc, _ = cis_report.validate_report_exit_code(audit_json, "audit", 0)
            self.assertEqual(rc, 0)

            # Remediation with FAILED -> non-zero even if playbook_rc == 0
            rem_json = tmp / "rem.json"
            agg_rem = cis_report.CISReportAggregator(
                run_id="r-rem", action="remediation", report_json=str(rem_json)
            )
            agg_rem.record_metadata(
                "v1",
                {"run_id": "r-rem", "host": "v1", "action": "remediation", "expected_ids": ["4.1.4"]},
            )
            agg_rem.record_structured_result(
                "v1",
                {
                    "run_id": "r-rem",
                    "host": "v1",
                    "id": "4.1.4",
                    "name": "UFW",
                    "type": "Automated",
                    "action": "remediation",
                    "status": "FAILED",
                    "canonical_status": "FAILED",
                    "reason": "post_check_still_fail",
                },
            )
            agg_rem.record_summary_state("v1", {"host": "v1", "complete": True})
            agg_rem.finalize(write_json=True)
            rc, msgs = cis_report.validate_report_exit_code(rem_json, "remediation", 0)
            self.assertNotEqual(rc, 0)
            self.assertTrue(any("FAILED=1" in m for m in msgs))

            # Remediation with FIXED + ALREADY_COMPLIANT + SKIPPED -> exit 0
            rem_ok_json = tmp / "rem_ok.json"
            agg_ok = cis_report.CISReportAggregator(
                run_id="r-rem-ok", action="remediation", report_json=str(rem_ok_json)
            )
            agg_ok.record_metadata(
                "v1",
                {
                    "run_id": "r-rem-ok",
                    "host": "v1",
                    "action": "remediation",
                    "expected_ids": ["1.1.1.1", "3.3.1.1", "4.1.4"],
                },
            )
            for rid, leg, canon, rsn in (
                ("1.1.1.1", "SKIP", "ALREADY_COMPLIANT", "already_compliant"),
                ("3.3.1.1", "FIXED", "FIXED", "verified_compliant"),
                ("4.1.4", "SKIP", "SKIPPED", "unapproved"),
            ):
                agg_ok.record_structured_result(
                    "v1",
                    {
                        "run_id": "r-rem-ok",
                        "host": "v1",
                        "id": rid,
                        "name": f"Rule {rid}",
                        "type": "Automated",
                        "action": "remediation",
                        "status": leg,
                        "canonical_status": canon,
                        "reason": rsn,
                    },
                )
            agg_ok.record_summary_state("v1", {"host": "v1", "complete": True})
            agg_ok.finalize(write_json=True)
            rc, _ = cis_report.validate_report_exit_code(rem_ok_json, "remediation", 0)
            self.assertEqual(rc, 0)

    def test_callback_unreachable_synthesizes_error_and_cli_interrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            report_path = tmp / "cb_report.json"
            old_env = {
                k: cis_report.os.environ.get(k)
                for k in ("CIS_RUN_ID", "CIS_ACTION", "CIS_REPORT_JSON")
            }
            try:
                cis_report.os.environ["CIS_RUN_ID"] = "run-cb"
                cis_report.os.environ["CIS_ACTION"] = "remediation"
                cis_report.os.environ["CIS_REPORT_JSON"] = str(report_path)

                cb = cis_report.CallbackModule()
                displayed: list[str] = []
                cb._display.display = lambda msg, **kwargs: displayed.append(str(msg))

                cb.v2_runner_on_ok(
                    _fake_result(
                        "victim-a",
                        "Display CIS run metadata",
                        {
                            "msg": {
                                "run_id": "run-cb",
                                "host": "victim-a",
                                "action": "remediation",
                                "expected_ids": ["1.1.1.1", "4.1.4"],
                                "report_json": str(report_path),
                            }
                        },
                    )
                )
                cb.v2_runner_on_ok(
                    _fake_result(
                        "victim-a",
                        "Record CIS structured result",
                        {
                            "msg": {
                                "run_id": "run-cb",
                                "host": "victim-a",
                                "id": "1.1.1.1",
                                "name": "cramfs",
                                "type": "Automated",
                                "action": "remediation",
                                "status": "SKIP",
                                "canonical_status": "ALREADY_COMPLIANT",
                                "reason": "already_compliant",
                            }
                        },
                    )
                )
                cb.v2_runner_on_unreachable(
                    _fake_result("victim-a", "4.1.4 | Check", {"msg": "Connection timed out"})
                )
                cb.v2_playbook_on_stats(SimpleNamespace())

                data = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertFalse(data["complete"])
                self.assertEqual(data["counts"]["ERROR"], 1)
                synth = [r for r in data["records"] if r["id"] == "4.1.4"][0]
                self.assertEqual(synth["reason"], "host_unreachable")
                self.assertTrue(any("INCOMPLETE REPORT" in line for line in displayed))
            finally:
                for k, v in old_env.items():
                    if v is None:
                        cis_report.os.environ.pop(k, None)
                    else:
                        cis_report.os.environ[k] = v

            # CLI interrupt lifecycle
            int_path = tmp / "int_report.json"
            self.assertEqual(
                cis_report.main(
                    [
                        "--init-report",
                        str(int_path),
                        "--run-id",
                        "run-int",
                        "--action",
                        "audit",
                        "--target",
                        "cis-victim",
                        "--member",
                        "all",
                    ]
                ),
                0,
            )
            self.assertEqual(
                cis_report.main(
                    [
                        "--mark-interrupted",
                        str(int_path),
                        "--run-id",
                        "run-int",
                        "--action",
                        "audit",
                        "--signal",
                        "SIGINT",
                    ]
                ),
                0,
            )
            rc, msgs = cis_report.validate_report_exit_code(int_path, "audit", 0)
            self.assertNotEqual(rc, 0)
            self.assertTrue(any("interrupted" in m.lower() for m in msgs))


if __name__ == "__main__":
    unittest.main()
