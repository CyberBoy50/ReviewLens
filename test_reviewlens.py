#!/usr/bin/env python3
"""ReviewLens test suite (stdlib unittest only).

Covers: rules firing on vulnerable fixtures and staying silent on clean
ones, diff parsing and comment positioning, report formats, file
selection, strict mode, and offline mode making zero network calls.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import reviewlens
import rules
from rules import analyze_file, analyze_text, list_rules

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
VULN_PY = os.path.join(FIX, "vulnerable_app.py")
CLEAN_PY = os.path.join(FIX, "clean_app.py")
VULN_JS = os.path.join(FIX, "vulnerable_app.js")
CLEAN_JS = os.path.join(FIX, "clean_app.js")
SAMPLE_DIFF = os.path.join(FIX, "sample.diff")


def rule_ids(path, strict=False):
    return {f.rule_id for f in analyze_file(path, strict=strict)}


def findings_for(path, strict=False):
    return analyze_file(path, strict=strict)


class TestRuleset(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(rules.RULES), 53)

    def test_rule_ids_unique(self):
        ids = [r.id for r in rules.RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_rule_has_cwe_severity_fix(self):
        for r in rules.RULES:
            self.assertTrue(r.cwe.startswith("CWE-"), r.id)
            self.assertIn(r.severity, ("critical", "high", "medium", "low"), r.id)
            self.assertTrue(r.fix, r.id)
            self.assertTrue(r.description, r.id)
            self.assertGreaterEqual(r.confidence, 0.5, r.id)
            self.assertLessEqual(r.confidence, 1.0, r.id)

    def test_list_rules_returns_all(self):
        self.assertEqual(len(list_rules(strict=True)), 53)
        # strict-only rules are hidden without strict
        self.assertLess(len(list_rules(strict=False)), 53)


class TestVulnerablePythonFixture(unittest.TestCase):
    """Each major rule must fire on the vulnerable fixture."""

    EXPECTED = {
        "RL-PY-01", "RL-PY-02", "RL-PY-03", "RL-PY-06", "RL-PY-09",
        "RL-PY-10", "RL-PY-11", "RL-PY-12", "RL-PY-13", "RL-PY-14",
        "RL-PY-15", "RL-PY-16", "RL-PY-17", "RL-PY-18", "RL-PY-19",
        "RL-PY-20", "RL-PY-21", "RL-PY-22", "RL-PY-23", "RL-PY-25",
        "RL-PY-26", "RL-PY-28", "RL-PY-30", "RL-PY-31", "RL-PY-32",
        "RL-PY-33", "RL-PY-34", "RL-PY-35", "RL-PY-37", "RL-PY-38",
        "RL-PY-39", "RL-PY-40", "RL-PY-41", "RL-PY-42", "RL-PY-43",
        "RL-PY-44", "RL-PY-45",
    }

    def test_all_expected_rules_fire(self):
        found = rule_ids(VULN_PY)
        missing = self.EXPECTED - found
        self.assertEqual(missing, set(), f"rules did not fire: {missing}")

    def test_findings_carry_severity_confidence_fix(self):
        for f in findings_for(VULN_PY):
            self.assertIn(f.severity, ("critical", "high", "medium", "low"))
            self.assertGreaterEqual(f.confidence, 0.5)
            self.assertTrue(f.fix)
            self.assertTrue(f.reasoning)
            self.assertTrue(f.cwe.startswith("CWE-"))

    def test_positioning_line_matches_snippet(self):
        with open(VULN_PY, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        for f in findings_for(VULN_PY):
            self.assertIn(f.snippet.strip(), lines[f.line - 1],
                          f"{f.rule_id} at line {f.line} does not match file")

    def test_sql_injection_position(self):
        hits = [f for f in findings_for(VULN_PY) if f.rule_id == "RL-PY-01"]
        self.assertTrue(hits)
        self.assertIn('cur.execute(f"SELECT', hits[0].snippet)

    def test_secret_key_position(self):
        hits = [f for f in findings_for(VULN_PY) if f.rule_id == "RL-PY-12"]
        self.assertTrue(hits)
        self.assertIn("SECRET_KEY", hits[0].snippet)


class TestCleanFixtures(unittest.TestCase):
    def test_clean_python_has_no_findings(self):
        self.assertEqual(findings_for(CLEAN_PY), [])

    def test_clean_python_has_no_findings_strict(self):
        self.assertEqual(findings_for(CLEAN_PY, strict=True), [])

    def test_clean_js_has_no_findings(self):
        self.assertEqual(findings_for(CLEAN_JS), [])

    def test_parameterised_query_not_flagged(self):
        code = 'cur.execute("SELECT * FROM t WHERE id = %s", (user_id,))\n'
        self.assertEqual(analyze_text("a.py", code), [])

    def test_safe_yaml_and_jwt_not_flagged(self):
        code = ("import yaml, jwt, os\n"
                "cfg = yaml.safe_load(data)\n"
                "t = jwt.encode({'u': 1}, os.environ['K'], algorithm='HS256')\n")
        self.assertEqual(analyze_text("a.py", code), [])

    def test_secrets_module_not_flagged(self):
        code = "import secrets\ntoken = secrets.token_urlsafe(32)\n"
        self.assertEqual(analyze_text("a.py", code), [])


class TestInlineRules(unittest.TestCase):
    """Rules not present in the fixtures, verified on inline snippets."""

    def test_jinja_safe_filter(self):
        code = 'return render_template("x.html", body=user_input | safe)\n'
        self.assertIn("RL-PY-04", {f.rule_id for f in analyze_text("a.py", code)})

    def test_html_response_fstring(self):
        code = ('from django.http import HttpResponse\n'
                'return HttpResponse(f"<h1>{request.GET[\'name\']}</h1>")\n')
        self.assertIn("RL-PY-05", {f.rule_id for f in analyze_text("a.py", code)})

    def test_jinja_template_render(self):
        code = ('from jinja2 import Template\n'
                't = Template(request.args.get("tpl"))\n'
                'out = t.render(name=request.args.get("name"))\n')
        ids = {f.rule_id for f in analyze_text("a.py", code)}
        self.assertIn("RL-PY-07", ids)

    def test_cors_wildcard(self):
        code = "from flask_cors import CORS\nCORS(app)\n"
        self.assertIn("RL-PY-27", {f.rule_id for f in analyze_text("a.py", code)})

    def test_mass_assignment_strict_only(self):
        code = "user = User.objects.create(**request.json)\n"
        self.assertNotIn("RL-PY-29",
                         {f.rule_id for f in analyze_text("a.py", code)})
        self.assertIn("RL-PY-29",
                      {f.rule_id for f in analyze_text("a.py", code, strict=True)})

    def test_assert_security_check_strict_only(self):
        code = 'assert user.password == stored\n'
        self.assertNotIn("RL-PY-36",
                         {f.rule_id for f in analyze_text("a.py", code)})
        self.assertIn("RL-PY-36",
                      {f.rule_id for f in analyze_text("a.py", code, strict=True)})

    def test_private_key_embedded(self):
        code = "KEY = '-----BEGIN RSA PRIVATE KEY-----\\nMII...\\n'\n"
        self.assertIn("RL-GEN-02", {f.rule_id for f in analyze_text("a.py", code)})

    def test_go_sprintf_sql(self):
        code = 'q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)\n'
        self.assertIn("RL-GO-01", {f.rule_id for f in analyze_text("a.go", code)})

    def test_php_shell_exec(self):
        code = "<?php $out = shell_exec($_GET['cmd']); ?>\n"
        self.assertIn("RL-GEN-04", {f.rule_id for f in analyze_text("a.php", code)})

    def test_unsupported_language_returns_nothing(self):
        self.assertEqual(analyze_text("notes.txt", "eval(x)\n"), [])
        self.assertEqual(analyze_text("notes.md", "# hello\n"), [])


class TestVulnerableJsFixture(unittest.TestCase):
    def test_js_rules_fire(self):
        found = rule_ids(VULN_JS)
        for rid in ("RL-JS-01", "RL-JS-02", "RL-JS-03", "RL-JS-04", "RL-GEN-03"):
            self.assertIn(rid, found, f"{rid} did not fire on vulnerable JS")


class TestDiffParsing(unittest.TestCase):
    def test_parse_diff_added_lines(self):
        with open(SAMPLE_DIFF, encoding="utf-8") as fh:
            added = reviewlens.parse_diff(fh.read())
        self.assertIn("app.py", added)
        self.assertEqual(added["app.py"][15],
                         '    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")')
        self.assertEqual(added["app.py"][36],
                         '    API_KEY = "sk-live-abcdef1234567890"')

    def test_diff_review_flags_only_added_lines(self):
        with open(SAMPLE_DIFF, encoding="utf-8") as fh:
            added = reviewlens.parse_diff(fh.read())
        report = reviewlens.review_files(["app.py"], strict=False,
                                         min_confidence=0.5, diff_added=added)
        flagged = {(f["rule_id"], f["line"]) for f in report["findings"]}
        self.assertIn(("RL-PY-01", 15), flagged)
        self.assertIn(("RL-PY-45", 15), flagged)
        self.assertIn(("RL-PY-18", 36), flagged)
        # The safe parameterised query on a context line must NOT be flagged.
        for _, line in flagged:
            self.assertNotIn(line, (16, 17),
                             "context line was incorrectly flagged")

    def test_diff_ignores_removed_lines(self):
        diff = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
                "@@ -1,2 +1,2 @@\n"
                "-eval(user_input)\n"
                "+x = 1\n")
        added = reviewlens.parse_diff(diff)
        self.assertEqual(added["a.py"], {1: "x = 1"})


class TestFileSelection(unittest.TestCase):
    def test_skips_vendored_minified_and_unsupported(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "node_modules", "pkg"))
            os.makedirs(os.path.join(tmp, "venv", "lib"))
            good = os.path.join(tmp, "app.py")
            open(good, "w").write("x = 1\n")
            for path in (os.path.join(tmp, "node_modules", "pkg", "a.js"),
                         os.path.join(tmp, "venv", "lib", "b.py"),
                         os.path.join(tmp, "app.min.js"),
                         os.path.join(tmp, "notes.txt"),
                         os.path.join(tmp, "data.json")):
                open(path, "w").write("eval(x)\n")
            selected, skipped = reviewlens.select_files(tmp)
            self.assertEqual(selected, [good])
            # vendored dirs are pruned during the walk, so they never
            # appear in either list; only the 3 visited-but-rejected
            # files are reported as skipped.
            self.assertEqual(len(skipped), 3)
            for bad in ("node_modules", "venv"):
                self.assertFalse(any(bad in f for f in selected))

    def test_single_file_selection(self):
        selected, _ = reviewlens.select_files(CLEAN_PY)
        self.assertEqual(selected, [CLEAN_PY])

    def test_bundling_groups_by_directory(self):
        bundles = reviewlens.bundle_by_directory(
            ["/a/x.py", "/a/y.py", "/b/z.py"])
        self.assertEqual(sorted(bundles), ["/a", "/b"])
        self.assertEqual(len(bundles["/a"]), 2)


class TestReportFormats(unittest.TestCase):
    def setUp(self):
        self.report = reviewlens.review_files([VULN_PY], strict=False,
                                              min_confidence=0.5)

    def test_json_round_trip_and_disclaimer(self):
        text = reviewlens.format_json(self.report)
        data = json.loads(text)
        self.assertEqual(data["tool"], "ReviewLens")
        self.assertIn("AUTHORIZED USE ONLY", data["disclaimer"])
        self.assertIn("PECA 2016", data["disclaimer"])
        self.assertGreater(data["summary"]["total"], 0)
        self.assertEqual(data["rules_run"], 53)

    def test_text_contains_disclaimer_and_positions(self):
        text = reviewlens.format_text(self.report)
        self.assertIn("AUTHORIZED USE ONLY", text)
        self.assertIn("vulnerable_app.py:", text)
        self.assertIn("Confidence:", text)
        self.assertIn("Fix:", text)

    def test_markdown_contains_disclaimer_and_table(self):
        text = reviewlens.format_markdown(self.report)
        self.assertIn("AUTHORIZED USE ONLY", text)
        self.assertIn("| critical |", text)
        self.assertIn("## Findings", text)

    def test_clean_report_says_no_findings(self):
        report = reviewlens.review_files([CLEAN_PY], strict=False,
                                         min_confidence=0.5)
        self.assertEqual(report["summary"]["total"], 0)
        self.assertIn("No findings", reviewlens.format_text(report))
        self.assertIn("No findings", reviewlens.format_markdown(report))


class TestOfflineMode(unittest.TestCase):
    def test_default_review_makes_zero_network_calls(self):
        """Patch every network entry point: offline review must not touch them."""
        with mock.patch("urllib.request.urlopen",
                        side_effect=AssertionError("network call!")), \
             mock.patch("socket.socket",
                        side_effect=AssertionError("network call!")), \
             mock.patch("socket.create_connection",
                        side_effect=AssertionError("network call!")):
            report = reviewlens.review_files([VULN_PY], strict=False,
                                             min_confidence=0.5)
        self.assertGreater(report["summary"]["total"], 0)
        self.assertTrue(report["offline"])
        self.assertEqual(report["mode"], "offline-deterministic")

    def test_ollama_unavailable_is_handled_not_raised(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=OSError("connection refused")):
            self.assertFalse(reviewlens.ollama_available())
            self.assertIsNone(reviewlens.ollama_note("a.py", "x = 1"))

    def test_ollama_absent_falls_back_to_deterministic(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=OSError("connection refused")):
            report = reviewlens.review_files(
                [VULN_PY], strict=False, min_confidence=0.5,
                ollama_model="llama3.1")
        self.assertGreater(report["summary"]["total"], 0)
        self.assertIn("unavailable", report["ollama"])
        self.assertEqual(report["local_model_notes"], [])


class TestCLI(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(HERE, "reviewlens.py"), *args],
            capture_output=True, text=True, cwd=HERE)

    def test_cli_vulnerable_exits_1(self):
        proc = self.run_cli("review", "--path", VULN_PY)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("AUTHORIZED USE ONLY", proc.stdout)

    def test_cli_clean_exits_0(self):
        proc = self.run_cli("review", "--path", CLEAN_PY)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings", proc.stdout)

    def test_cli_json_format(self):
        proc = self.run_cli("review", "--path", VULN_PY, "--format", "json")
        data = json.loads(proc.stdout)
        self.assertEqual(data["tool"], "ReviewLens")
        self.assertIn("disclaimer", data)

    def test_cli_markdown_format(self):
        proc = self.run_cli("review", "--path", VULN_PY, "--format", "markdown")
        self.assertIn("# ReviewLens Report", proc.stdout)

    def test_cli_diff_mode(self):
        proc = self.run_cli("review", "--diff", SAMPLE_DIFF)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("RL-PY-01", proc.stdout)

    def test_cli_strict_enables_strict_rules(self):
        code = "user = User.objects.create(**request.json)\n"
        with tempfile.NamedTemporaryFile("w", suffix=".py",
                                        delete=False) as fh:
            fh.write(code)
            path = fh.name
        try:
            normal = self.run_cli("review", "--path", path)
            strict = self.run_cli("review", "--path", path, "--strict")
            self.assertNotIn("RL-PY-29", normal.stdout)
            self.assertIn("RL-PY-29", strict.stdout)
        finally:
            os.unlink(path)

    def test_cli_list_rules(self):
        proc = self.run_cli("list-rules")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("RL-PY-01", proc.stdout)
        self.assertIn("53 rules total", proc.stdout)

    def test_cli_missing_path_errors(self):
        proc = self.run_cli("review", "--path", "/nonexistent/dir")
        self.assertEqual(proc.returncode, 2)

    def test_cli_offline_flag_is_default(self):
        proc = self.run_cli("review", "--path", CLEAN_PY, "--offline")
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
