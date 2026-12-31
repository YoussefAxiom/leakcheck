"""Unit tests. Fixtures only: no network, no real credentials."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from leakcheck.cli import main as cli_main
from leakcheck.report import render_json, render_sarif, render_text
from leakcheck.rules import redact, scan_line, shannon_entropy
from leakcheck.scanner import Allowlist, scan_path

FIXTURES = Path(__file__).parent / "fixtures"


def scan(fixture: str, allowlist: Allowlist | None = None):
    return scan_path(FIXTURES / fixture, allowlist or Allowlist())


class PatternTests(unittest.TestCase):
    def test_aws_key_is_found_and_redacted(self):
        findings = list(scan_line('key = "AKIAIOSFODNN7EXAMPLE"', "a.py", 1))
        self.assertTrue(any(f.rule_id == "aws-access-key-id" for f in findings))
        aws = next(f for f in findings if f.rule_id == "aws-access-key-id")
        self.assertIn("*", aws.match)
        self.assertNotIn("IOSFODNN7", aws.match)

    def test_github_token_is_found(self):
        findings = list(scan_line('token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"', "b.py", 3))
        self.assertTrue(any(f.rule_id == "github-token" for f in findings))

    def test_database_url_with_password_is_found(self):
        findings = list(scan_line("url = 'mysql://root:sup3rs3cret@localhost/db'", "c.py", 1))
        self.assertTrue(any(f.rule_id == "database-url-with-password" for f in findings))

    def test_private_key_block_is_found(self):
        findings = list(scan_line("-----BEGIN RSA PRIVATE KEY-----", "k.pem", 1))
        self.assertTrue(any(f.rule_id == "private-key-block" for f in findings))

    def test_placeholders_are_not_findings(self):
        for line in [
            'api_key = "your_api_key_here"',
            'password = "xxxxxxxxxxxxxxxxxxxx"',
            'token = "${GITHUB_TOKEN}"',
            'secret = "changeme"',
        ]:
            self.assertEqual(list(scan_line(line, "p.py", 1)), [], line)

    def test_plain_text_is_not_a_finding(self):
        self.assertEqual(list(scan_line("result = compute(values, 10)", "x.py", 1)), [])


class EntropyTests(unittest.TestCase):
    def test_entropy_of_random_string_is_high(self):
        self.assertGreater(shannon_entropy("Xk9fQ2mZ7pL4vT8sR1nB6wY3cJ5hD0gA"), 4.0)

    def test_entropy_of_repeated_string_is_low(self):
        self.assertLess(shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaa"), 1.0)

    def test_high_entropy_assignment_is_flagged(self):
        findings = list(scan_line('api_key = "Xk9fQ2mZ7pL4vT8sR1nB6wY3cJ5hD0gA"', "e.py", 2))
        self.assertTrue(any(f.rule_id == "high-entropy-secret" for f in findings))

    def test_redact_keeps_only_the_edges(self):
        self.assertEqual(redact("abcdefghijklmnop"), "abcd********mnop")
        self.assertEqual(redact("short"), "*****")


class ScannerTests(unittest.TestCase):
    def test_dirty_fixture_finds_every_secret(self):
        result = scan("dirty")
        rules = {f.rule_id for f in result.findings}
        self.assertIn("aws-access-key-id", rules)
        self.assertIn("github-token", rules)
        self.assertIn("database-url-with-password", rules)
        self.assertGreaterEqual(len(result.findings), 4)
        self.assertGreaterEqual(len(result.high), 3)

    def test_placeholder_fixture_is_clean(self):
        result = scan_path(FIXTURES / "dirty" / "placeholders.py", Allowlist())
        placeholders = [f for f in result.findings if f.path == "placeholders.py"]
        self.assertEqual(placeholders, [])

    def test_clean_fixture_has_no_findings(self):
        self.assertEqual(scan("clean").findings, [])

    def test_allowlist_by_path_silences_a_file(self):
        allow = Allowlist({"config.py"})
        result = scan("dirty", allow)
        self.assertFalse([f for f in result.findings if f.path == "config.py"])

    def test_allowlist_by_rule_silences_one_rule(self):
        allow = Allowlist({"config.py:github-token"})
        result = scan("dirty", allow)
        rules = {f.rule_id for f in result.findings if f.path == "config.py"}
        self.assertNotIn("github-token", rules)
        self.assertIn("aws-access-key-id", rules)

    def test_allowlist_by_fingerprint_silences_one_finding(self):
        first = scan("dirty")
        target = first.findings[0]
        allow = Allowlist({target.fingerprint})
        second = scan("dirty", allow)
        self.assertNotIn(target.fingerprint, {f.fingerprint for f in second.findings})

    def test_exclude_glob_skips_files(self):
        result = scan_path(FIXTURES / "dirty", Allowlist(), exclude_globs=["*.py"])
        self.assertEqual(result.findings, [])


class ReportTests(unittest.TestCase):
    def test_text_report_lists_findings_and_summary(self):
        text = render_text(scan("dirty"))
        self.assertIn("aws-access-key-id", text)
        self.assertIn("finding(s)", text)

    def test_json_report_has_counts_and_no_secrets(self):
        payload = json.loads(render_json(scan("dirty")))
        self.assertGreater(payload["finding_count"], 0)
        self.assertIn("high_count", payload)
        for finding in payload["findings"]:
            self.assertNotIn("IOSFODNN7EXAMPLE", finding["match"])

    def test_sarif_report_is_valid_shape(self):
        sarif = json.loads(render_sarif(scan("dirty")))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "leakcheck")
        self.assertGreater(len(run["results"]), 0)
        first = run["results"][0]
        self.assertIn("ruleId", first)
        self.assertIn("physicalLocation", first["locations"][0])


class CliTests(unittest.TestCase):
    def test_clean_directory_exits_zero(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main([str(FIXTURES / "clean")])
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", buffer.getvalue())

    def test_dirty_directory_exits_one(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main([str(FIXTURES / "dirty")]), 1)

    def test_json_format_is_machine_readable(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cli_main([str(FIXTURES / "dirty"), "--format", "json"])
        payload = json.loads(buffer.getvalue())
        self.assertGreater(payload["finding_count"], 0)

    def test_staged_mode_scans_only_staged_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            (repo / "clean.txt").write_text("nothing to see\n")
            subprocess.run(["git", "add", "clean.txt"], cwd=repo, check=True)
            buffer = io.StringIO()
            cwd = Path.cwd()
            try:
                import os

                os.chdir(repo)
                with redirect_stdout(buffer):
                    code = cli_main(["--staged"])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 0)

            (repo / "secret.py").write_text('token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n')
            subprocess.run(["git", "add", "secret.py"], cwd=repo, check=True)
            try:
                import os

                os.chdir(repo)
                with redirect_stdout(io.StringIO()):
                    code = cli_main(["--staged"])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 1)


class SelfScanTests(unittest.TestCase):
    """The repository must stay clean under its own scanner."""

    def test_repository_self_scan_has_no_findings(self):
        root = Path(__file__).resolve().parents[1]
        allowlist = Allowlist.load(root / ".leakcheck-ignore")
        result = scan_path(root, allowlist, ["tests/fixtures/**"])
        self.assertGreater(result.files_scanned, 5)
        self.assertEqual(
            [f"{f.path}:{f.line} {f.rule_id}" for f in result.findings],
            [],
            "leakcheck found something in its own tree",
        )

    def test_allowlist_exempts_only_the_test_file(self):
        root = Path(__file__).resolve().parents[1]
        allowlist = Allowlist.load(root / ".leakcheck-ignore")
        self.assertIn("tests/test_leakcheck.py", allowlist.entries)
        self.assertNotIn("leakcheck/scanner.py", allowlist.entries)


if __name__ == "__main__":
    unittest.main()


class StagedPathTests(unittest.TestCase):
    """--staged has to scan the repository it was pointed at, not the current directory."""

    def _repo(self, path: Path) -> Path:
        subprocess.run(["git", "init", "-q"], cwd=path, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=path, check=True)
        subprocess.run(["git", "config", "user.name", "t"], cwd=path, check=True)
        return path

    def test_staged_scan_reads_the_repository_it_is_given(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._repo(repo)
            (repo / "secret.py").write_text('token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n')
            subprocess.run(["git", "add", "secret.py"], cwd=repo, check=True)

            # Run from somewhere else entirely, the way a hook invoked from another
            # project (or a script with a different cwd) would.
            elsewhere = Path(tmp) / "elsewhere"
            elsewhere.mkdir()
            cwd = Path.cwd()
            try:
                import os

                os.chdir(elsewhere)
                with redirect_stdout(io.StringIO()) as buffer:
                    code = cli_main(["--staged", str(repo)])
            finally:
                os.chdir(cwd)

            self.assertEqual(code, 1, "the staged secret in the given path was not reported")
            self.assertIn("github-token", buffer.getvalue())

    def test_staged_scan_with_nothing_staged_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._repo(Path(tmp))

            with redirect_stdout(io.StringIO()):
                code = cli_main(["--staged", str(repo)])

            self.assertEqual(code, 2)

    def test_scanning_an_empty_directory_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stdout(io.StringIO()):
                code = cli_main([tmp])

            self.assertEqual(code, 2)


class FailOnTests(unittest.TestCase):
    """--fail-on decides which severity fails the build; the default stays high."""

    MEDIUM_ONLY = 'api_key = "Xk9fQ2mZ7pL4vT8sR1nB6wY3cJ5hD0gA"\n'

    def _scan(self, *extra: str) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.py").write_text(self.MEDIUM_ONLY)
            with redirect_stdout(io.StringIO()) as buffer:
                code = cli_main([tmp, *extra])
            self.assertIn("MEDIUM", buffer.getvalue())
            return code

    def test_a_medium_finding_does_not_fail_by_default(self):
        self.assertEqual(self._scan(), 0)

    def test_fail_on_medium_fails_on_a_medium_finding(self):
        self.assertEqual(self._scan("--fail-on", "medium"), 1)

    def test_fail_on_low_also_fails_on_a_medium_finding(self):
        self.assertEqual(self._scan("--fail-on", "low"), 1)

    def test_fail_on_high_ignores_a_medium_finding(self):
        self.assertEqual(self._scan("--fail-on", "high"), 0)
