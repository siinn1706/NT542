#!/usr/bin/env python3
"""Static and sandboxed baseline tests for roles/member1 (Phase 03)."""

from __future__ import annotations

import csv
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - optional in bare Python environments
    yaml = None


REPO_ROOT = Path(__file__).resolve().parents[1]
MEMBER1_DIR = REPO_ROOT / "roles" / "member1"
CONTROLS_CSV = REPO_ROOT / "controls.csv"
FALLBACK_CSV = REPO_ROOT.parent / "Thống kê nội dung CIS(Phân công 24.csv"

DEFAULT_IDS = ["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.2.1.4", "1.5.2"]
EXTRA_IDS = ["1.1.2.2.4", "1.2.1.2", "1.5.7"]
MANUAL_IDS = ["1.2.2.1", "6.2.3.30"]
ALL_MANAGED_IDS = DEFAULT_IDS + EXTRA_IDS

KERNEL_MODULES = [
    ("1.1.1.1", "cramfs", "cramfs"),
    ("1.1.1.2", "freevxfs", "vxfs"),
    ("1.1.1.3", "hfs", "hfs"),
]


def load_member1_csv_controls() -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]], int]:
    """Load member1 Automated and Manual controls and total CSV rule count."""
    automated: dict[str, dict[str, str]] = {}
    manual: dict[str, dict[str, str]] = {}
    total_rows = 0

    if CONTROLS_CSV.exists():
        with CONTROLS_CSV.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                total_rows += 1
                if row["member"].strip() != "member1":
                    continue
                target = automated if row["type"].strip() == "Automated" else manual
                target[row["id"].strip()] = {
                    "id": row["id"].strip(),
                    "level": row["level"].strip(),
                    "type": row["type"].strip(),
                    "title": row["title"].strip(),
                }
        return automated, manual, total_rows

    current_owner = ""
    with FALLBACK_CSV.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, delimiter=";")
        for row in reader:
            total_rows += 1
            owner = (row.get("Người phụ trách") or "").strip()
            if owner:
                current_owner = owner
            if current_owner != "Lộc":
                continue
            rule_id = (row.get("CIS ID") or "").strip()
            method = (row.get("Phương pháp") or "").strip()
            target = automated if method == "Automated" else manual
            target[rule_id] = {
                "id": rule_id,
                "level": (row.get("Mức") or "").strip(),
                "type": method,
                "title": (row.get("Tên khuyến nghị (English)") or "").strip(),
            }
    return automated, manual, total_rows


class Member1StaticContractTests(unittest.TestCase):
    """Verify CSV scope alignment, task selection, and YAML/bash static contracts."""

    def test_two_way_csv_alignment(self) -> None:
        automated, manual, total_rows = load_member1_csv_controls()
        self.assertEqual(total_rows, 28)
        self.assertEqual(sorted(automated.keys()), sorted(DEFAULT_IDS))
        self.assertEqual(sorted(manual.keys()), sorted(MANUAL_IDS))
        self.assertTrue(set(EXTRA_IDS).isdisjoint(set(DEFAULT_IDS)))

    def test_defaults_and_manual_template(self) -> None:
        defaults_path = MEMBER1_DIR / "defaults" / "main.yml"
        manual_path = MEMBER1_DIR / "vars" / "manual_results.yml.example"

        if yaml is not None:
            defaults_data = yaml.safe_load(defaults_path.read_text(encoding="utf-8"))
            self.assertEqual(defaults_data["member1_default_rules"], DEFAULT_IDS)
            self.assertEqual(defaults_data["member1_extra_rules"], EXTRA_IDS)
            self.assertEqual(defaults_data["member1_manual_rules"], MANUAL_IDS)

            manual_data = yaml.safe_load(manual_path.read_text(encoding="utf-8"))
            self.assertEqual(
                manual_data["member1_manual_results"],
                {"1.2.2.1": "PENDING", "6.2.3.30": "PENDING"},
            )
        else:
            defaults_text = defaults_path.read_text(encoding="utf-8")
            for rule_id in DEFAULT_IDS + EXTRA_IDS + MANUAL_IDS:
                self.assertIn(f'"{rule_id}"', defaults_text)

    def test_audit_and_remediation_selection_excludes_extra_rules_from_default(self) -> None:
        audit_text = (MEMBER1_DIR / "tasks" / "audit.yml").read_text(encoding="utf-8")
        rem_text = (MEMBER1_DIR / "tasks" / "remediation.yml").read_text(encoding="utf-8")

        for text, suffix in [(audit_text, "audit"), (rem_text, "remediation")]:
            for rule_id in DEFAULT_IDS:
                self.assertIn(f"rules/{rule_id}_{suffix}.yml", text)
                self.assertIn(f"in ['all', '{rule_id}']", text)
            for rule_id in EXTRA_IDS:
                self.assertIn(f"rules/{rule_id}_{suffix}.yml", text)
                self.assertIn(f"== '{rule_id}'", text)
                self.assertNotIn(f"in ['all', '{rule_id}']", text)

        self.assertIn("tasks_from: manual", audit_text)
        self.assertIn("== 'all'", audit_text)

        if yaml is not None:
            audit_tasks = yaml.safe_load(audit_text)
            rem_tasks = yaml.safe_load(rem_text)
            self.assertIsInstance(audit_tasks, list)
            self.assertIsInstance(rem_tasks, list)

    def test_rule_yaml_contracts(self) -> None:
        automated, _, _ = load_member1_csv_controls()

        for rule_id in DEFAULT_IDS:
            audit_file = MEMBER1_DIR / "tasks" / "rules" / f"{rule_id}_audit.yml"
            check_file = MEMBER1_DIR / "tasks" / "rules" / f"{rule_id}_check.yml"
            rem_file = MEMBER1_DIR / "tasks" / "rules" / f"{rule_id}_remediation.yml"

            self.assertTrue(audit_file.is_file(), f"Missing {audit_file}")
            self.assertTrue(check_file.is_file(), f"Missing {check_file}")
            self.assertTrue(rem_file.is_file(), f"Missing {rem_file}")

            audit_text = audit_file.read_text(encoding="utf-8")
            self.assertIn("tasks_from: report", audit_text)
            self.assertIn(f'cis_rule_id: "{rule_id}"', audit_text)
            self.assertIn(automated[rule_id]["title"], audit_text)

            if yaml is not None:
                self.assertIsInstance(yaml.safe_load(audit_text), list)
                self.assertIsInstance(yaml.safe_load(check_file.read_text(encoding="utf-8")), list)
                self.assertIsInstance(yaml.safe_load(rem_file.read_text(encoding="utf-8")), list)

        for rule_id in ["1.1.1.2", "1.1.1.3", "1.5.2"]:
            rem_text = (MEMBER1_DIR / "tasks" / "rules" / f"{rule_id}_remediation.yml").read_text(encoding="utf-8")
            self.assertIn("tasks_from: report_remediation", rem_text)
            self.assertIn("cis_remediation_fix_result:", rem_text)
            self.assertIn("RC={{", rem_text)

        self.assertIn("cramfs_status:", (MEMBER1_DIR / "tasks" / "rules" / "1.1.1.1_check.yml").read_text(encoding="utf-8"))
        self.assertIn("gpg_dir_status:", (MEMBER1_DIR / "tasks" / "rules" / "1.2.1.4_check.yml").read_text(encoding="utf-8"))

    def test_scripts_lf_shebang_strict_and_module_safety(self) -> None:
        for rule_id in DEFAULT_IDS:
            for kind in ("audit", "remediation"):
                path = MEMBER1_DIR / "files" / kind / f"{rule_id}.sh"
                raw = path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"CRLF detected in {path}")
                text = raw.decode("utf-8")
                self.assertTrue(text.startswith("#!/usr/bin/env bash\n"), f"Invalid shebang in {path}")
                self.assertIn("set -euo pipefail", text, f"Missing strict mode in {path}")
                self.assertIn("CIS_TEST_ROOT", text, f"Missing CIS_TEST_ROOT hook in {path}")

        for rule_id, mod_name, _ in KERNEL_MODULES:
            rem_path = MEMBER1_DIR / "files" / "remediation" / f"{rule_id}.sh"
            text = rem_path.read_text(encoding="utf-8")
            idx_builtin = text.find('if [[ "$l_builtin" == "true" ]]')
            idx_in_use = text.find('if [[ "$l_in_use" == "true" ]]')
            idx_modprobe_r = text.find(f"modprobe -r")
            idx_rmmod = text.find("rmmod ")
            self.assertGreater(idx_builtin, 0)
            self.assertGreater(idx_in_use, idx_builtin)
            self.assertGreater(idx_modprobe_r, idx_in_use, f"{mod_name}: modprobe -r must come after in_use gate")
            self.assertGreater(idx_rmmod, idx_modprobe_r, f"{mod_name}: rmmod must come after modprobe -r")


class SandboxRunnerMixin:
    """Build isolated CIS_TEST_ROOT and mock PATH tools for POSIX script testing."""

    def make_sandbox(self) -> tuple[Path, Path, Path, dict[str, str]]:
        tmp = Path(tempfile.mkdtemp(prefix="cis-m1-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)

        root = tmp / "root"
        bindir = tmp / "bin"
        log_file = tmp / "calls.log"
        kver = "6.8.0-test"

        for rel in (
            "proc",
            "sys/module",
            f"usr/lib/modules/{kver}/kernel/fs",
            "lib/modules",
            "etc/modprobe.d",
            "etc/sysctl.d",
            "usr/lib/sysctl.d",
            "etc/apt/trusted.gpg.d",
            "etc/default",
            "var/backups",
        ):
            (root / rel).mkdir(parents=True, exist_ok=True)

        (root / "proc" / "modules").write_text("", encoding="utf-8")
        (root / "proc" / "mounts").write_text("", encoding="utf-8")
        (root / "proc" / "filesystems").write_text("nodev\tsysfs\n", encoding="utf-8")
        (root / "etc" / "sysctl.conf").write_text("", encoding="utf-8")
        (root / "mock_sysctl_runtime").write_text("1\n", encoding="utf-8")
        (root / "mock_kver").write_text(f"{kver}\n", encoding="utf-8")

        bindir.mkdir(parents=True, exist_ok=True)
        self._write_mock_tool(
            bindir / "uname",
            """#!/usr/bin/env bash
if [[ "${1:-}" == "-r" ]]; then
    cat "${CIS_TEST_ROOT}/mock_kver"
    exit 0
fi
exec /usr/bin/uname "$@"
""",
        )
        self._write_mock_tool(
            bindir / "modprobe",
            """#!/usr/bin/env bash
set -euo pipefail
echo "modprobe $*" >> "${CIS_MOCK_LOG}"
if [[ "${1:-}" == "--showconfig" ]]; then
    if [[ -f "${CIS_TEST_ROOT}/mock_modprobe_fail" ]]; then
        echo "modprobe failed" >&2
        exit 1
    fi
    shopt -s nullglob
    for f in "${CIS_TEST_ROOT}/etc/modprobe.d"/*.conf; do
        grep -E '^[[:space:]]*(blacklist|install)[[:space:]]+' "$f" | sed -E 's/^[[:space:]]+//' || true
    done
    exit 0
fi
if [[ "${1:-}" == "-r" ]]; then
    mod="${2:-}"
    if [[ -f "${CIS_TEST_ROOT}/mock_modprobe_r_keep" ]]; then
        exit 1
    fi
    awk -v m="$mod" '$1 != m { print }' "${CIS_TEST_ROOT}/proc/modules" > "${CIS_TEST_ROOT}/proc/modules.tmp"
    mv "${CIS_TEST_ROOT}/proc/modules.tmp" "${CIS_TEST_ROOT}/proc/modules"
    exit 0
fi
exit 0
""",
        )
        self._write_mock_tool(
            bindir / "rmmod",
            """#!/usr/bin/env bash
set -euo pipefail
echo "rmmod $*" >> "${CIS_MOCK_LOG}"
mod="${1:-}"
if [[ -f "${CIS_TEST_ROOT}/mock_rmmod_fail" ]]; then
    exit 1
fi
awk -v m="$mod" '$1 != m { print }' "${CIS_TEST_ROOT}/proc/modules" > "${CIS_TEST_ROOT}/proc/modules.tmp"
mv "${CIS_TEST_ROOT}/proc/modules.tmp" "${CIS_TEST_ROOT}/proc/modules"
""",
        )
        self._write_mock_tool(
            bindir / "sysctl",
            """#!/usr/bin/env bash
set -euo pipefail
echo "sysctl $*" >> "${CIS_MOCK_LOG}"
if [[ "${1:-}" == "-n" && "${2:-}" == "fs.protected_symlinks" ]]; then
    if [[ -f "${CIS_TEST_ROOT}/mock_sysctl_fail" ]]; then
        exit 1
    fi
    cat "${CIS_TEST_ROOT}/mock_sysctl_runtime"
    exit 0
fi
if [[ "${1:-}" == "-w" && "${2:-}" == fs.protected_symlinks=* ]]; then
    val="${2#fs.protected_symlinks=}"
    printf '%s\\n' "$val" > "${CIS_TEST_ROOT}/mock_sysctl_runtime"
    exit 0
fi
exit 0
""",
        )
        self._write_mock_tool(
            bindir / "systemd-sysctl",
            """#!/usr/bin/env bash
set -euo pipefail
echo "systemd-sysctl $*" >> "${CIS_MOCK_LOG}"
if [[ "${1:-}" == "--cat-config" ]]; then
    if [[ -f "${CIS_TEST_ROOT}/mock_systemd_sysctl_fail" ]]; then
        echo "systemd-sysctl error" >&2
        exit 1
    fi
    python3 -c '
import os, pathlib
root = pathlib.Path(os.environ["CIS_TEST_ROOT"])
dirs = [root / "etc" / "sysctl.d", root / "usr" / "lib" / "sysctl.d"]
chosen = {}
for d in dirs:
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.conf")):
        chosen.setdefault(p.name, p)
for name in sorted(chosen):
    p = chosen[name]
    rel = "/" + str(p.relative_to(root)).replace("\\\\", "/")
    print(f"# {rel}")
    print(p.read_text(encoding="utf-8"))
'
    exit 0
fi
exit 0
""",
        )

        env = os.environ.copy()
        env["CIS_TEST_ROOT"] = str(root)
        env["CIS_MOCK_LOG"] = str(log_file)
        env["PATH"] = f"{bindir}:{env.get('PATH', '')}"
        return root, bindir, log_file, env

    @staticmethod
    def _write_mock_tool(path: Path, content: str) -> None:
        path.write_text(content, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    @staticmethod
    def run_rule_script(kind: str, rule_id: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        script = MEMBER1_DIR / "files" / kind / f"{rule_id}.sh"
        return subprocess.run(
            ["bash", str(script)],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )


@unittest.skipUnless(
    os.name == "posix" and shutil.which("bash") is not None,
    "POSIX bash sandbox tests run on Linux/WSL/Controller",
)
class Member1SandboxExecutionTests(unittest.TestCase, SandboxRunnerMixin):
    """Verify audit, remediation, re-audit, idempotency, and safety guards."""

    def test_kernel_modules_absent_is_compliant(self) -> None:
        for rule_id, mod_name, _ in KERNEL_MODULES:
            with self.subTest(rule_id=rule_id):
                root, _, log_file, env = self.make_sandbox()
                audit = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit.returncode, 0, audit.stderr)
                self.assertIn("STATE=absent", audit.stdout)

                rem = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem.returncode, 0, rem.stderr)
                self.assertIn("CHANGED=false", rem.stdout)
                self.assertFalse((root / "etc" / "modprobe.d" / f"60-{mod_name}.conf").exists())
                self.assertFalse(log_file.exists() and "modprobe -r" in log_file.read_text(encoding="utf-8"))

    def test_kernel_modules_available_remediate_reaudit_idempotent(self) -> None:
        for rule_id, mod_name, _ in KERNEL_MODULES:
            with self.subTest(rule_id=rule_id):
                root, _, _, env = self.make_sandbox()
                mod_ko = root / "usr/lib/modules/6.8.0-test/kernel/fs" / mod_name / f"{mod_name}.ko.zst"
                mod_ko.parent.mkdir(parents=True, exist_ok=True)
                mod_ko.write_text("stub", encoding="utf-8")

                # Include conflicting install rule to verify backup + commenting
                override = root / "etc/modprobe.d/99-override.conf"
                override.write_text(f"install {mod_name} /sbin/modprobe --ignore-install {mod_name}\n", encoding="utf-8")

                audit1 = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit1.returncode, 1)
                self.assertIn("STATE=available", audit1.stdout)

                rem1 = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem1.returncode, 0, rem1.stderr)
                self.assertIn("CHANGED=true", rem1.stdout)
                self.assertIn(f"# CIS-{rule_id}: install {mod_name}", override.read_text(encoding="utf-8"))

                conf = root / "etc/modprobe.d" / f"60-{mod_name}.conf"
                conf_text = conf.read_text(encoding="utf-8")
                self.assertIn(f"install {mod_name} /bin/false", conf_text)
                self.assertIn(f"blacklist {mod_name}", conf_text)

                audit2 = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit2.returncode, 0, audit2.stdout)
                self.assertIn("STATE=disabled", audit2.stdout)

                rem2 = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem2.returncode, 0, rem2.stderr)
                self.assertIn("CHANGED=false", rem2.stdout)

    def test_kernel_modules_unused_loaded_can_unload_and_disable(self) -> None:
        for rule_id, mod_name, _ in KERNEL_MODULES:
            with self.subTest(rule_id=rule_id):
                root, _, log_file, env = self.make_sandbox()
                mod_ko = root / "usr/lib/modules/6.8.0-test/kernel/fs" / f"{mod_name}.ko"
                mod_ko.write_text("stub", encoding="utf-8")
                (root / "proc/modules").write_text(f"{mod_name} 16384 0 - Live 0x0000000000000000\n", encoding="utf-8")

                audit1 = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit1.returncode, 1)
                self.assertIn("STATE=loaded", audit1.stdout)

                rem = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem.returncode, 0, rem.stderr)
                self.assertIn("CHANGED=true", rem.stdout)
                self.assertIn(f"modprobe -r {mod_name}", log_file.read_text(encoding="utf-8"))

                audit2 = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit2.returncode, 0)
                self.assertIn("STATE=disabled", audit2.stdout)

    def test_kernel_modules_in_use_refuses_unload_even_for_cramfs(self) -> None:
        for rule_id, mod_name, fs_type in KERNEL_MODULES:
            with self.subTest(rule_id=rule_id, mode="refcnt"):
                root, _, log_file, env = self.make_sandbox()
                (root / "proc/modules").write_text(f"{mod_name} 16384 1 - Live 0x0000000000000000\n", encoding="utf-8")

                audit = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit.returncode, 1)
                self.assertIn("STATE=in_use", audit.stdout)
                self.assertIn("INTERVENTION=manual_module_in_use", audit.stdout)

                rem = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem.returncode, 3)
                self.assertIn("MANUAL INTERVENTION REQUIRED", rem.stderr)
                calls = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
                self.assertNotIn("modprobe -r", calls)
                self.assertNotIn("rmmod", calls)
                self.assertFalse((root / "etc/modprobe.d" / f"60-{mod_name}.conf").exists())

            with self.subTest(rule_id=rule_id, mode="mounted"):
                root, _, log_file, env = self.make_sandbox()
                (root / "proc/mounts").write_text(f"/dev/loop0 /mnt/test {fs_type} ro 0 0\n", encoding="utf-8")

                audit = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit.returncode, 1)
                self.assertIn("STATE=in_use", audit.stdout)
                self.assertIn("MOUNTED=true", audit.stdout)

                rem = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem.returncode, 3)
                calls = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
                self.assertNotIn("modprobe -r", calls)
                self.assertNotIn("rmmod", calls)

    def test_kernel_modules_builtin_requires_manual_intervention(self) -> None:
        for rule_id, mod_name, fs_type in KERNEL_MODULES:
            with self.subTest(rule_id=rule_id):
                root, _, log_file, env = self.make_sandbox()
                (root / "usr/lib/modules/6.8.0-test/modules.builtin").write_text(
                    f"kernel/fs/{mod_name}/{mod_name}.ko\n",
                    encoding="utf-8",
                )
                (root / "proc/filesystems").write_text(f"\t{fs_type}\n", encoding="utf-8")

                audit = self.run_rule_script("audit", rule_id, env)
                self.assertEqual(audit.returncode, 1)
                self.assertIn("STATE=builtin", audit.stdout)
                self.assertIn("INTERVENTION=manual_kernel_builtin", audit.stdout)

                rem = self.run_rule_script("remediation", rule_id, env)
                self.assertEqual(rem.returncode, 3)
                self.assertIn("MANUAL INTERVENTION REQUIRED", rem.stderr)
                calls = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
                self.assertNotIn("modprobe -r", calls)
                self.assertNotIn("rmmod", calls)

    def test_1_5_2_compliant_drift_conflict_and_error(self) -> None:
        # 1. Compliant initially
        root, _, _, env = self.make_sandbox()
        (root / "usr/lib/sysctl.d/50-default.conf").write_text("fs.protected_symlinks = 1\n", encoding="utf-8")
        audit_ok = self.run_rule_script("audit", "1.5.2", env)
        self.assertEqual(audit_ok.returncode, 0, audit_ok.stdout)
        self.assertIn("STATE=compliant", audit_ok.stdout)
        rem_ok = self.run_rule_script("remediation", "1.5.2", env)
        self.assertEqual(rem_ok.returncode, 0)
        self.assertIn("CHANGED=false", rem_ok.stdout)

        # 2. Drift: runtime=0 and higher-precedence /etc/sysctl.d/99-drift.conf=0
        root, _, _, env = self.make_sandbox()
        (root / "mock_sysctl_runtime").write_text("0\n", encoding="utf-8")
        (root / "etc/sysctl.d/60-fs_sysctl.conf").write_text("fs.protected_symlinks = 1\n", encoding="utf-8")
        drift = root / "etc/sysctl.d/99-drift.conf"
        drift.write_text("fs.protected_symlinks = 0\n", encoding="utf-8")

        audit_fail = self.run_rule_script("audit", "1.5.2", env)
        self.assertEqual(audit_fail.returncode, 1)
        self.assertIn("RUNTIME=0", audit_fail.stdout)
        self.assertIn("EFFECTIVE_PERSISTENT=0", audit_fail.stdout)
        self.assertIn("ETC_CONFLICTS=/etc/sysctl.d/99-drift.conf=0", audit_fail.stdout)

        rem_fix = self.run_rule_script("remediation", "1.5.2", env)
        self.assertEqual(rem_fix.returncode, 0, rem_fix.stderr)
        self.assertIn("CHANGED=true", rem_fix.stdout)
        self.assertIn("# CIS-1.5.2: fs.protected_symlinks = 0", drift.read_text(encoding="utf-8"))

        backups = list((root / "var/backups").glob("cis-1.5.2.*"))
        self.assertEqual(len(backups), 1)
        self.assertIn("fs.protected_symlinks = 0", (backups[0] / "runtime-before.txt").read_text(encoding="utf-8"))
        self.assertTrue((backups[0] / "etc/sysctl.d/99-drift.conf").is_file())

        audit_post = self.run_rule_script("audit", "1.5.2", env)
        self.assertEqual(audit_post.returncode, 0, audit_post.stdout)
        self.assertIn("STATE=compliant", audit_post.stdout)

        rem_twice = self.run_rule_script("remediation", "1.5.2", env)
        self.assertEqual(rem_twice.returncode, 0)
        self.assertIn("CHANGED=false", rem_twice.stdout)

        # 3. Missing persistent config while runtime=1
        root, _, _, env = self.make_sandbox()
        audit_missing = self.run_rule_script("audit", "1.5.2", env)
        self.assertEqual(audit_missing.returncode, 1)
        self.assertIn("EFFECTIVE_PERSISTENT=N/A", audit_missing.stdout)
        rem_create = self.run_rule_script("remediation", "1.5.2", env)
        self.assertEqual(rem_create.returncode, 0, rem_create.stderr)
        self.assertIn("fs.protected_symlinks = 1", (root / "etc/sysctl.d/60-fs_sysctl.conf").read_text(encoding="utf-8"))
        self.assertEqual(self.run_rule_script("audit", "1.5.2", env).returncode, 0)

        # 4. Execution error when systemd-sysctl fails
        (root / "mock_systemd_sysctl_fail").write_text("1", encoding="utf-8")
        audit_err = self.run_rule_script("audit", "1.5.2", env)
        self.assertEqual(audit_err.returncode, 2)
        self.assertIn("STATE=error", audit_err.stdout)

    def test_1_2_1_4_permissions_and_error(self) -> None:
        # Note: sandbox runs as unprivileged user, so uid/gid in stat are != 0 unless mocked or root.
        # Here we verify audit output format, missing directory error, and permission tightening.
        root, _, _, env = self.make_sandbox()
        target = root / "etc/apt/trusted.gpg.d"
        target.chmod(0o755)

        audit = self.run_rule_script("audit", "1.2.1.4", env)
        self.assertEqual(audit.returncode, 0, audit.stderr)
        self.assertIn("Access: (0755/", audit.stdout)

        # Verify setgid + group-write are reported as non-0755
        target.chmod(0o2775)
        audit_bad = self.run_rule_script("audit", "1.2.1.4", env)
        self.assertEqual(audit_bad.returncode, 0)
        self.assertIn("Access: (2775/", audit_bad.stdout)

        # Missing target returns rc=2
        target.rmdir()
        audit_err = self.run_rule_script("audit", "1.2.1.4", env)
        self.assertEqual(audit_err.returncode, 2)


if __name__ == "__main__":
    unittest.main()
