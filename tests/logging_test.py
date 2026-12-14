import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
MEMBER4_DIR = REPO_ROOT / "roles" / "member4"
AUDIT_DIR = MEMBER4_DIR / "files" / "audit"
REMEDIATION_DIR = MEMBER4_DIR / "files" / "remediation"
RULES_DIR = MEMBER4_DIR / "tasks" / "rules"

RULE_IDS = ("6.1.1.1.1", "6.1.2.1", "6.1.2.2", "6.1.2.8", "6.1.2.9")


def extract_6129_parser():
    script_text = (AUDIT_DIR / "6.1.2.9.sh").read_text(encoding="utf-8")
    marker = "<<'PYEOF'\n"
    if marker not in script_text:
        raise AssertionError("Embedded Python parser marker missing in 6.1.2.9.sh")
    body = script_text.split(marker, 1)[1]
    if "\nPYEOF" not in body:
        raise AssertionError("Embedded Python parser closing marker missing in 6.1.2.9.sh")
    return body.rsplit("\nPYEOF", 1)[0]


def make_mock_executable(directory, name, body):
    path = pathlib.Path(directory) / name
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class TestRsyslogTlsParser6129(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser_src = extract_6129_parser()

    def run_parser(self, files_map, entry="rsyslog.conf", env_extra=None):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            for rel_path, content in files_map.items():
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                rendered = content.replace("{ROOT}", root.as_posix())
                target.write_text(rendered, encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env.pop("CIS_TLS_TARGET", None)
            env.pop("CIS_TLS_PORT", None)
            env.pop("CIS_TLS_PEER", None)
            if env_extra:
                env.update(env_extra)

            proc = subprocess.run(
                [sys.executable, "-c", self.parser_src, str(root / entry)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def test_valid_single_line_omfwd(self):
        conf = (
            'action(type="omfwd" target="10.0.1.10" port="6514" '
            'protocol="tcp" StreamDriver="gtls" StreamDriverMode="1" '
            'StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")\n'
        )
        rc, out, _ = self.run_parser(
            {"rsyslog.conf": conf},
            env_extra={
                "CIS_TLS_TARGET": "10.0.1.10",
                "CIS_TLS_PORT": "6514",
                "CIS_TLS_PEER": "cis-controller",
            },
        )
        self.assertEqual(rc, 0)
        self.assertIn("Config=PASS", out)
        self.assertIn("RuntimeDelivery=UNVERIFIED", out)
        self.assertIn("Target=10.0.1.10:6514", out)

    def test_valid_multiline_forward_all_with_global_and_include(self):
        main_conf = (
            'module(load="imuxsock")\n'
            "$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat\n"
            "$IncludeConfig {ROOT}/rsyslog.d/*.conf\n"
        )
        ufw_conf = ':msg,contains,"[UFW " /var/log/ufw.log\n& stop\n'
        default_conf = "*.*;auth,authpriv.none -/var/log/syslog\n"
        tls_conf = (
            "global(\n"
            '    DefaultNetstreamDriverCAFile="/etc/rsyslog-tls/ca.crt"\n'
            '    DefaultNetstreamDriverCertFile="/etc/rsyslog-tls/victim.crt"\n'
            '    DefaultNetstreamDriverKeyFile="/etc/rsyslog-tls/victim.key"\n'
            ")\n\n"
            "*.* action(\n"
            '    type="omfwd"\n'
            '    target="10.0.1.10"\n'
            '    port="6514"\n'
            '    protocol="tcp"\n'
            '    StreamDriver="gtls"\n'
            '    StreamDriverMode="1"\n'
            '    StreamDriverAuthMode="x509/name"\n'
            '    StreamDriverPermittedPeers="cis-controller"\n'
            '    queue.type="LinkedList"\n'
            "    action.resumeRetryCount=-1\n"
            ")\n"
        )
        rc, out, _ = self.run_parser(
            {
                "rsyslog.conf": main_conf,
                "rsyslog.d/20-ufw.conf": ufw_conf,
                "rsyslog.d/50-default.conf": default_conf,
                "rsyslog.d/60-cis-tls-forward.conf": tls_conf,
            },
            env_extra={
                "CIS_TLS_TARGET": "10.0.1.10",
                "CIS_TLS_PORT": "6514",
                "CIS_TLS_PEER": "cis-controller",
            },
        )
        self.assertEqual(rc, 0)
        self.assertIn("Config=PASS", out)
        self.assertIn("60-cis-tls-forward.conf", out)

    def test_tls_forward_limited_to_one_program_or_facility_fails(self):
        action = (
            'action(type="omfwd" target="10.0.1.10" port="6514" '
            'protocol="tcp" StreamDriver="gtls" StreamDriverMode="1" '
            'StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")'
        )
        env = {
            "CIS_TLS_TARGET": "10.0.1.10",
            "CIS_TLS_PORT": "6514",
            "CIS_TLS_PEER": "cis-controller",
        }
        for conf in (
            'if ($programname == "cis-nginx") then {\n    ' + action + "\n}\n",
            'if $programname == "cis-nginx" then ' + action + "\n",
            "auth,authpriv.* " + action + "\n",
        ):
            with self.subTest(conf=conf):
                rc, out, _ = self.run_parser({"rsyslog.conf": conf}, env_extra=env)
                self.assertEqual(rc, 1)
                self.assertIn("Config=FAIL", out)
                self.assertIn("forwards only filtered messages", out)

    def test_valid_rainerscript_nested_include_and_array_peer(self):
        main_conf = (
            "include(\n"
            '    file="{ROOT}/conf.d/*.conf"\n'
            '    mode="optional"\n'
            ")\n"
        )
        mid_conf = 'include(file="{ROOT}/nested/tls.conf" mode="required")\n'
        tls_conf = (
            "global(defaultnetstreamdriver=\"gtls\")\n"
            "action(\n"
            '    type="omfwd"\n'
            '    target="10.0.2.20"\n'
            "    port=6514\n"
            '    protocol="tcp"\n'
            "    streamdrivermode=1\n"
            '    streamdriverauthmode="x509/name"\n'
            '    streamdriverpermittedpeers=["cis-controller"]\n'
            ")\n"
        )
        rc, out, _ = self.run_parser(
            {
                "rsyslog.conf": main_conf,
                "conf.d/10-inc.conf": mid_conf,
                "nested/tls.conf": tls_conf,
            },
            env_extra={
                "CIS_TLS_TARGET": "10.0.2.20",
                "CIS_TLS_PORT": "6514",
                "CIS_TLS_PEER": "cis-controller",
            },
        )
        self.assertEqual(rc, 0)
        self.assertIn("Config=PASS", out)

    def test_commented_out_and_quoted_fake_omfwd_fail(self):
        conf = (
            '# action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")\n'
            "/*\n"
            'action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")\n'
            "*/\n"
            ':msg,contains,"StreamDriver=\\"gtls\\" action(type=\\"omfwd\\")" /var/log/x.log\n'
        )
        rc, out, _ = self.run_parser({"rsyslog.conf": conf})
        self.assertEqual(rc, 1)
        self.assertIn("Config=FAIL", out)

    def test_inline_comment_disabling_tls_attribute_fails(self):
        conf = (
            "action(\n"
            '    type="omfwd"\n'
            '    target="10.0.1.10"\n'
            '    port="6514"\n'
            '    protocol="tcp"\n'
            '    StreamDriver="gtls"\n'
            '    /* StreamDriverMode="1" */\n'
            '    # StreamDriverAuthMode="x509/name"\n'
            '    StreamDriverPermittedPeers="cis-controller"\n'
            ")\n"
        )
        rc, out, _ = self.run_parser({"rsyslog.conf": conf})
        self.assertEqual(rc, 1)
        self.assertIn("StreamDriverMode=unset", out)

    def test_split_attributes_across_two_actions_never_merged(self):
        conf = (
            "action(\n"
            '    type="omfwd"\n'
            '    target="10.0.1.10"\n'
            '    port="6514"\n'
            '    protocol="tcp"\n'
            '    StreamDriver="gtls"\n'
            ")\n"
            "action(\n"
            '    type="omfwd"\n'
            '    target="10.0.1.10"\n'
            '    port="6514"\n'
            '    protocol="tcp"\n'
            '    StreamDriverMode="1"\n'
            '    StreamDriverAuthMode="x509/name"\n'
            '    StreamDriverPermittedPeers="cis-controller"\n'
            ")\n"
        )
        rc, out, _ = self.run_parser({"rsyslog.conf": conf})
        self.assertEqual(rc, 1)
        self.assertIn("Config=FAIL", out)

    def test_missing_or_weak_tls_parameters_fail(self):
        base = (
            'action(type="omfwd" target="10.0.1.10" port="6514" '
            'protocol="{proto}" StreamDriver="{drv}" StreamDriverMode="{mode}" '
            'StreamDriverAuthMode="{auth}" StreamDriverPermittedPeers="{peer}")\n'
        )
        cases = [
            {"proto": "udp", "drv": "gtls", "mode": "1", "auth": "x509/name", "peer": "cis-controller"},
            {"proto": "tcp", "drv": "ptcp", "mode": "1", "auth": "x509/name", "peer": "cis-controller"},
            {"proto": "tcp", "drv": "gtls", "mode": "0", "auth": "x509/name", "peer": "cis-controller"},
            {"proto": "tcp", "drv": "gtls", "mode": "1", "auth": "anon", "peer": "cis-controller"},
            {"proto": "tcp", "drv": "gtls", "mode": "1", "auth": "x509/certvalid", "peer": "cis-controller"},
            {"proto": "tcp", "drv": "gtls", "mode": "1", "auth": "x509/name", "peer": "*"},
            {"proto": "tcp", "drv": "gtls", "mode": "1", "auth": "x509/name", "peer": ""},
        ]
        for case in cases:
            with self.subTest(case=case):
                rc, out, _ = self.run_parser({"rsyslog.conf": base.format(**case)})
                self.assertEqual(rc, 1)
                self.assertIn("Config=FAIL", out)

    def test_wrong_target_port_or_peer_fails(self):
        conf = (
            'action(type="omfwd" target="10.0.1.99" port="6514" protocol="tcp" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="wrong-peer")\n'
        )
        for env in (
            {"CIS_TLS_TARGET": "10.0.1.10", "CIS_TLS_PORT": "6514", "CIS_TLS_PEER": "wrong-peer"},
            {"CIS_TLS_TARGET": "10.0.1.99", "CIS_TLS_PORT": "10514", "CIS_TLS_PEER": "wrong-peer"},
            {"CIS_TLS_TARGET": "10.0.1.99", "CIS_TLS_PORT": "6514", "CIS_TLS_PEER": "cis-controller"},
        ):
            with self.subTest(env=env):
                rc, out, _ = self.run_parser({"rsyslog.conf": conf}, env_extra=env)
                self.assertEqual(rc, 1)
                self.assertIn("Config=FAIL", out)

    def test_valid_tls_plus_plaintext_omfwd_or_legacy_forward_fails(self):
        tls = (
            'action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")\n'
        )
        plain_omfwd = 'action(type="omfwd" target="10.0.1.20" port="514" protocol="tcp")\n'
        rc1, out1, _ = self.run_parser({"rsyslog.conf": tls + plain_omfwd})
        self.assertEqual(rc1, 1)
        self.assertIn("Config=FAIL", out1)

        rc2, out2, _ = self.run_parser({"rsyslog.conf": tls + "*.* @@10.0.1.20:514\n"})
        self.assertEqual(rc2, 1)
        self.assertIn("Legacy remote forwarding", out2)

    def test_ruleset_binding_and_disabled_include(self):
        unbound = (
            'ruleset(name="unused") {\n'
            '    action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")\n'
            "}\n"
        )
        rc_unbound, out_unbound, _ = self.run_parser({"rsyslog.conf": unbound})
        self.assertEqual(rc_unbound, 1)
        self.assertIn("unbound ruleset unused", out_unbound)

        bound = unbound + 'if ($programname == "cis-nginx") then call unused\n'
        rc_bound, out_bound, _ = self.run_parser({"rsyslog.conf": bound})
        self.assertEqual(rc_bound, 0)
        self.assertIn("Config=PASS", out_bound)

        disabled_inc = (
            'include(file="{ROOT}/tls.conf" config.enabled="off")\n'
        )
        tls = (
            'action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            'StreamDriverPermittedPeers="cis-controller")\n'
        )
        rc_dis, _, _ = self.run_parser({"rsyslog.conf": disabled_inc, "tls.conf": tls})
        self.assertEqual(rc_dis, 1)

    def test_unparseable_configs_return_error_with_reason(self):
        bad_cases = [
            ("unterminated_comment", "/* never closed\n"),
            ("unterminated_string", 'action(type="omfwd)\n'),
            ("unterminated_action", 'action(type="omfwd" target="10.0.1.10"\n'),
            ("unmatched_rbrace", "}\n"),
            ("unclosed_lbrace", 'if ($programname == "x") then {\n'),
            ("missing_equals", 'action(type "omfwd")\n'),
            ("duplicate_param", 'action(type="omfwd" target="a" target="b")\n'),
            ("missing_required_include", 'include(file="{ROOT}/missing.conf" mode="required")\n'),
        ]
        for label, content in bad_cases:
            with self.subTest(label=label):
                rc, out, _ = self.run_parser({"rsyslog.conf": content})
                self.assertEqual(rc, 2)
                self.assertIn("Config=ERROR", out)
                self.assertIn("Reason=", out)

    def test_include_cycle_returns_error(self):
        rc, out, _ = self.run_parser(
            {
                "rsyslog.conf": 'include(file="{ROOT}/a.conf")\n',
                "a.conf": 'include(file="{ROOT}/b.conf")\n',
                "b.conf": 'include(file="{ROOT}/a.conf")\n',
            }
        )
        self.assertEqual(rc, 2)
        self.assertIn("Include cycle", out)

    def test_invalid_port_env_returns_error(self):
        rc, out, _ = self.run_parser(
            {"rsyslog.conf": 'action(type="omfwd" target="10.0.1.10")\n'},
            env_extra={"CIS_TLS_PORT": "99999"},
        )
        self.assertEqual(rc, 2)
        self.assertIn("CIS_TLS_PORT out of range", out)


class TestStaticInterfaceAndHygiene(unittest.TestCase):
    def test_scripts_exist_lf_and_shebang(self):
        for folder in (AUDIT_DIR, REMEDIATION_DIR):
            for rule_id in RULE_IDS:
                script = folder / f"{rule_id}.sh"
                self.assertTrue(script.is_file(), f"Missing script {script}")
                raw = script.read_bytes()
                self.assertNotIn(b"\r", raw, f"CR found in {script}")
                self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"))

    def test_check_tasks_preserve_interface(self):
        required_facts = (
            "cis_rule_id:",
            "cis_rule_name:",
            "cis_rule_type:",
            "cis_rule_status:",
            "cis_rule_actual:",
            "cis_rule_expected:",
            "cis_rule_default:",
            "register: cis_check_result",
        )
        for rule_id in RULE_IDS:
            check_yml = RULES_DIR / f"{rule_id}_check.yml"
            text = check_yml.read_text(encoding="utf-8")
            for token in required_facts:
                self.assertIn(token, text, f"Missing {token} in {check_yml}")

        check_6129 = (RULES_DIR / "6.1.2.9_check.yml").read_text(encoding="utf-8")
        for env_key in ("CIS_TLS_TARGET:", "CIS_TLS_PORT:", "CIS_TLS_PEER:"):
            self.assertIn(env_key, check_6129)

    def test_remediation_6129_safety_and_status_separation(self):
        text = (REMEDIATION_DIR / "6.1.2.9.sh").read_text(encoding="utf-8")
        self.assertIn('APPROVED="${CIS_TLS_APPROVED:-false}"', text)
        self.assertIn('"$RSYSLOGD_BIN" -N1', text)
        self.assertLess(
            text.index('"$RSYSLOGD_BIN" -N1'),
            text.index("systemctl restart rsyslog"),
        )
        self.assertIn("ConfigStatus=CONFIGURED", text)
        self.assertIn("HandshakeStatus=", text)
        self.assertIn("DeliveryStatus=UNVERIFIED", text)
        self.assertNotRegex(text, re.compile(r"cat\s+.*victim\.key"))


@unittest.skipUnless(os.name == "posix", "Requires POSIX bash runtime")
class TestMember4BashScriptsPosix(unittest.TestCase):
    def run_bash_script(self, script_path, mock_bin, env_extra=None):
        env = os.environ.copy()
        env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            ["/bin/bash", str(script_path)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def test_bash_syntax_all_member4_scripts(self):
        for folder in (AUDIT_DIR, REMEDIATION_DIR):
            for rule_id in RULE_IDS:
                script = folder / f"{rule_id}.sh"
                proc = subprocess.run(
                    ["/bin/bash", "-n", str(script)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{script}: {proc.stderr}")

    def test_61111_audit_and_remediation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = pathlib.Path(tmpdir) / "bin"
            mock_bin.mkdir()
            state_file = pathlib.Path(tmpdir) / "state"

            make_mock_executable(
                mock_bin,
                "systemctl",
                f"""
state_file="{state_file}"
case "$1" in
    show)
        prop="$3"
        case "$prop" in
            --property=LoadState) grep '^LOAD=' "$state_file" | cut -d= -f2 ;;
            --property=ActiveState) grep '^ACTIVE=' "$state_file" | cut -d= -f2 ;;
        esac
        ;;
    unmask)
        sed -i 's/^LOAD=.*/LOAD=loaded/' "$state_file"
        ;;
    start)
        if grep -q '^FAIL_START=1' "$state_file"; then exit 0; fi
        sed -i 's/^ACTIVE=.*/ACTIVE=active/' "$state_file"
        ;;
esac
""",
            )

            state_file.write_text("LOAD=loaded\nACTIVE=active\n", encoding="utf-8")
            rc, out, _ = self.run_bash_script(AUDIT_DIR / "6.1.1.1.1.sh", mock_bin)
            self.assertEqual(rc, 0)
            self.assertEqual(out.strip(), "Service=active")

            state_file.write_text("LOAD=masked\nACTIVE=inactive\n", encoding="utf-8")
            rc, out, _ = self.run_bash_script(AUDIT_DIR / "6.1.1.1.1.sh", mock_bin)
            self.assertEqual(rc, 1)
            self.assertIn("LoadState=masked", out)

            rc, out, _ = self.run_bash_script(REMEDIATION_DIR / "6.1.1.1.1.sh", mock_bin)
            self.assertEqual(rc, 0)
            self.assertIn("Service=active", out)

            state_file.write_text("LOAD=loaded\nACTIVE=inactive\nFAIL_START=1\n", encoding="utf-8")
            rc, _, err = self.run_bash_script(REMEDIATION_DIR / "6.1.1.1.1.sh", mock_bin)
            self.assertNotEqual(rc, 0)
            self.assertIn("failed to become active", err)

    def test_6121_and_6128_audit_and_apt_cache_remediation(self):
        for rule_id, pkg in (("6.1.2.1", "rsyslog"), ("6.1.2.8", "rsyslog-gnutls")):
            with tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                mock_bin = root / "bin"
                mock_bin.mkdir()
                lists_dir = root / "lists"
                lists_dir.mkdir()
                log_file = root / "calls.log"
                pkg_state = root / "pkg_status"
                candidate_file = root / "candidate"
                fail_update = root / "fail_update"
                fail_install = root / "fail_install"

                make_mock_executable(
                    mock_bin,
                    "dpkg-query",
                    f"""
status="$(cat "{pkg_state}" 2>/dev/null || true)"
if [[ "$status" == "MISSING" ]]; then
    echo "dpkg-query: no packages found matching {pkg}" >&2
    exit 1
elif [[ "$status" == "DB_ERROR" ]]; then
    echo "dpkg-query: error: corrupted database" >&2
    exit 2
fi
printf '%s' "$status"
""",
                )
                make_mock_executable(
                    mock_bin,
                    "apt-get",
                    f"""
echo "apt-get $*" >> "{log_file}"
if [[ "$1" == "update" ]]; then
    if [[ -f "{fail_update}" ]]; then exit 100; fi
    mkdir -p "{lists_dir}"
    echo "Package: {pkg}" > "{lists_dir}/ubuntu_Packages"
    exit 0
fi
if [[ "$1" == "install" ]]; then
    if [[ -f "{fail_install}" ]]; then exit 100; fi
    echo -n "install ok installed" > "{pkg_state}"
    exit 0
fi
""",
                )
                make_mock_executable(
                    mock_bin,
                    "apt-cache",
                    f"""
echo "  Candidate: $(cat "{candidate_file}")"
""",
                )

                # Audit: installed vs missing vs half-configured vs dpkg error
                pkg_state.write_text("install ok installed", encoding="utf-8")
                rc, out, _ = self.run_bash_script(AUDIT_DIR / f"{rule_id}.sh", mock_bin)
                self.assertEqual(rc, 0)
                self.assertEqual(out.strip(), f"Package={pkg}, Installed=True")

                pkg_state.write_text("MISSING", encoding="utf-8")
                rc, out, _ = self.run_bash_script(AUDIT_DIR / f"{rule_id}.sh", mock_bin)
                self.assertEqual(rc, 1)
                self.assertEqual(out.strip(), f"Package={pkg}, Installed=False")

                pkg_state.write_text("install ok half-configured", encoding="utf-8")
                rc, out, _ = self.run_bash_script(AUDIT_DIR / f"{rule_id}.sh", mock_bin)
                self.assertEqual(rc, 1)
                self.assertIn("half-configured", out)

                pkg_state.write_text("DB_ERROR", encoding="utf-8")
                rc, _, _ = self.run_bash_script(AUDIT_DIR / f"{rule_id}.sh", mock_bin)
                self.assertEqual(rc, 2)

                base_env = {
                    "CIS_APT_LISTS_DIR": str(lists_dir),
                    "CIS_APT_STAMP_FILE": str(root / "no-stamp"),
                    "CIS_APT_CACHE_MAX_AGE": "3600",
                }

                # 1) Missing cache -> runs update then install
                pkg_state.write_text("MISSING", encoding="utf-8")
                candidate_file.write_text("8.2406.0-1", encoding="utf-8")
                rc, out, _ = self.run_bash_script(
                    REMEDIATION_DIR / f"{rule_id}.sh", mock_bin, base_env
                )
                self.assertEqual(rc, 0)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(calls[0], "apt-get update")
                self.assertIn("install", calls[1])
                self.assertIn("install ok installed", out)

                # 2) Fresh cache with candidate -> skips update
                log_file.write_text("", encoding="utf-8")
                pkg_state.write_text("MISSING", encoding="utf-8")
                rc, _, _ = self.run_bash_script(
                    REMEDIATION_DIR / f"{rule_id}.sh", mock_bin, base_env
                )
                self.assertEqual(rc, 0)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(calls), 1)
                self.assertIn("install", calls[0])

                # 3) Stale cache -> triggers update
                log_file.write_text("", encoding="utf-8")
                pkg_state.write_text("MISSING", encoding="utf-8")
                old = time.time() - 7200
                os.utime(lists_dir / "ubuntu_Packages", (old, old))
                rc, _, _ = self.run_bash_script(
                    REMEDIATION_DIR / f"{rule_id}.sh", mock_bin, base_env
                )
                self.assertEqual(rc, 0)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(calls[0], "apt-get update")

                # 4) Fresh cache but Candidate: (none) -> triggers update
                log_file.write_text("", encoding="utf-8")
                pkg_state.write_text("MISSING", encoding="utf-8")
                candidate_file.write_text("(none)", encoding="utf-8")
                rc, _, _ = self.run_bash_script(
                    REMEDIATION_DIR / f"{rule_id}.sh", mock_bin, base_env
                )
                self.assertEqual(rc, 0)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(calls[0], "apt-get update")

                # 5) Update failure aborts before install
                log_file.write_text("", encoding="utf-8")
                pkg_state.write_text("MISSING", encoding="utf-8")
                fail_update.write_text("1", encoding="utf-8")
                rc, _, _ = self.run_bash_script(
                    REMEDIATION_DIR / f"{rule_id}.sh", mock_bin, base_env
                )
                self.assertNotEqual(rc, 0)
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(calls, ["apt-get update"])
                fail_update.unlink()

                # 6) Install failure returns non-zero
                candidate_file.write_text("8.2406.0-1", encoding="utf-8")
                fail_install.write_text("1", encoding="utf-8")
                rc, _, _ = self.run_bash_script(
                    REMEDIATION_DIR / f"{rule_id}.sh", mock_bin, base_env
                )
                self.assertNotEqual(rc, 0)
                fail_install.unlink()

    def test_6122_audit_and_remediation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = pathlib.Path(tmpdir) / "bin"
            mock_bin.mkdir()
            state_file = pathlib.Path(tmpdir) / "state"

            make_mock_executable(
                mock_bin,
                "systemctl",
                f"""
state_file="{state_file}"
case "$1" in
    show)
        case "$3" in
            --property=LoadState) grep '^LOAD=' "$state_file" | cut -d= -f2 ;;
            --property=ActiveState) grep '^ACTIVE=' "$state_file" | cut -d= -f2 ;;
        esac
        ;;
    is-enabled)
        val="$(grep '^ENABLED=' "$state_file" | cut -d= -f2)"
        echo "$val"
        [[ "$val" == "enabled" ]]
        ;;
    unmask)
        if grep -q '^LOAD=masked' "$state_file"; then
            sed -i 's/^LOAD=.*/LOAD=loaded/' "$state_file"
        fi
        ;;
    enable)
        if ! grep -q '^KEEP_RUNTIME=1' "$state_file"; then
            sed -i 's/^ENABLED=.*/ENABLED=enabled/' "$state_file"
        fi
        ;;
    start)
        sed -i 's/^ACTIVE=.*/ACTIVE=active/' "$state_file"
        ;;
esac
""",
            )

            state_file.write_text("LOAD=loaded\nENABLED=enabled\nACTIVE=active\n", encoding="utf-8")
            rc, out, _ = self.run_bash_script(AUDIT_DIR / "6.1.2.2.sh", mock_bin)
            self.assertEqual(rc, 0)
            self.assertEqual(out.strip(), "Enabled=enabled, Active=active")

            state_file.write_text("LOAD=loaded\nENABLED=enabled-runtime\nACTIVE=active\n", encoding="utf-8")
            rc, out, _ = self.run_bash_script(AUDIT_DIR / "6.1.2.2.sh", mock_bin)
            self.assertEqual(rc, 1)
            self.assertIn("enabled-runtime", out)

            state_file.write_text("LOAD=not-found\nENABLED=not-found\nACTIVE=inactive\n", encoding="utf-8")
            rc, out, _ = self.run_bash_script(AUDIT_DIR / "6.1.2.2.sh", mock_bin)
            self.assertEqual(rc, 1)
            self.assertIn("Enabled=not-found", out)

            rc, _, err = self.run_bash_script(REMEDIATION_DIR / "6.1.2.2.sh", mock_bin)
            self.assertNotEqual(rc, 0)
            self.assertIn("6.1.2.1", err)

            state_file.write_text("LOAD=masked\nENABLED=masked\nACTIVE=inactive\n", encoding="utf-8")
            rc, out, _ = self.run_bash_script(REMEDIATION_DIR / "6.1.2.2.sh", mock_bin)
            self.assertEqual(rc, 0)
            self.assertIn("Enabled=enabled, Active=active", out)

    def test_6129_bash_wrapper_and_non_root_remediation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            conf = root / "rsyslog.conf"
            conf.write_text(
                'action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" '
                'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
                'StreamDriverPermittedPeers="cis-controller")\n',
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "CIS_RSYSLOG_CONF": str(conf),
                    "CIS_TLS_TARGET": "10.0.1.10",
                    "CIS_TLS_PORT": "6514",
                    "CIS_TLS_PEER": "cis-controller",
                }
            )
            proc = subprocess.run(
                ["/bin/bash", str(AUDIT_DIR / "6.1.2.9.sh")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertIn("Config=PASS", proc.stdout)

            env["CIS_RSYSLOG_CONF"] = str(root / "nonexistent.conf")
            proc_missing = subprocess.run(
                ["/bin/bash", str(AUDIT_DIR / "6.1.2.9.sh")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_missing.returncode, 2)
            self.assertIn("Config=ERROR", proc_missing.stdout)

        if os.geteuid() != 0:
            proc_rem = subprocess.run(
                ["/bin/bash", str(REMEDIATION_DIR / "6.1.2.9.sh")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_rem.returncode, 2)
            self.assertIn("Root privileges required", proc_rem.stderr)


if __name__ == "__main__":
    unittest.main()
