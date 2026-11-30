"""Command line interface tests."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from leakhound.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main

ALNUM = "Zx9Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0k"
GITHUB_TOKEN = "ghp" + "_" + (ALNUM * 2)[:36]


class CliTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, name, content):
        path = os.path.join(self.root, name)
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    # -- exit codes --------------------------------------------------------

    def test_clean_directory_exits_zero(self):
        self.write("clean.py", "value = 1\n")
        code, out, _ = self.run_cli(self.root)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("no leaks found", out)

    def test_findings_exit_one(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        code, out, _ = self.run_cli(self.root)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("github-token", out)

    def test_fail_on_none_always_exits_zero(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        code, _, _ = self.run_cli(self.root, "--fail-on", "none")
        self.assertEqual(code, EXIT_CLEAN)

    def test_fail_on_low_catches_low_findings(self):
        self.write("blob.py", 'blob = "%s"\n' % ("Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0kA9sX4zQ2w"))
        code, _, _ = self.run_cli(self.root, "--fail-on", "low")
        self.assertEqual(code, EXIT_FINDINGS)

    def test_missing_path_exits_two(self):
        code, _, _ = self.run_cli(os.path.join(self.root, "nope"))
        self.assertEqual(code, EXIT_ERROR)

    def test_unknown_rule_exits_two(self):
        code, _, err = self.run_cli(self.root, "--rule", "nope")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("unknown rule", err)

    # -- formats -----------------------------------------------------------

    def test_json_output_is_valid(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        code, out, _ = self.run_cli(self.root, "-f", "json")
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(out)
        self.assertEqual(payload["tool"]["name"], "leakhound")
        self.assertEqual(payload["summary"]["findings"], 1)
        self.assertEqual(payload["findings"][0]["rule_id"], "github-token")

    def test_json_masks_secrets_by_default(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        _, out, _ = self.run_cli(self.root, "-f", "json")
        payload = json.loads(out)
        self.assertNotEqual(payload["findings"][0]["secret"], GITHUB_TOKEN)
        self.assertIn("*", payload["findings"][0]["secret"])

    def test_no_redact_shows_full_secret(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        _, out, _ = self.run_cli(self.root, "-f", "json", "--no-redact")
        payload = json.loads(out)
        self.assertEqual(payload["findings"][0]["secret"], GITHUB_TOKEN)

    def test_sarif_output_is_valid(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        _, out, _ = self.run_cli(self.root, "-f", "sarif")
        payload = json.loads(out)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "leakhound")
        self.assertEqual(run["results"][0]["ruleId"], "github-token")
        self.assertEqual(run["results"][0]["level"], "error")
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["region"]["startLine"], 1)

    def test_sarif_masks_the_secret(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        _, out, _ = self.run_cli(self.root, "-f", "sarif")
        self.assertNotIn(GITHUB_TOKEN, out)

    # -- output file -------------------------------------------------------

    def test_output_file_is_written(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        target = os.path.join(self.root, "report.json")
        code, out, err = self.run_cli(self.root, "-f", "json", "-o", target)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertTrue(os.path.isfile(target))
        self.assertIn("wrote", err)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["summary"]["findings"], 1)

    def test_quiet_writes_file_without_stdout(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        target = os.path.join(self.root, "report.json")
        code, out, err = self.run_cli(self.root, "-f", "json", "-o", target, "--quiet")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertEqual(out, "")
        self.assertEqual(err, "")
        self.assertTrue(os.path.isfile(target))

    def test_quiet_without_output_prints_nothing(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        _, out, _ = self.run_cli(self.root, "--quiet")
        self.assertEqual(out, "")

    # -- misc --------------------------------------------------------------

    def test_list_rules(self):
        code, out, _ = self.run_cli("--list-rules")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("aws-access-key-id", out)
        self.assertIn("file-dotenv", out)

    def test_no_color_strips_ansi(self):
        self.write("leak.py", 'token = "%s"\n' % GITHUB_TOKEN)
        _, out, _ = self.run_cli(self.root, "--no-color")
        self.assertNotIn("\033[", out)

    def test_min_confidence_high_hides_low(self):
        self.write("blob.py", 'blob = "%s"\n' % ("Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0kA9sX4zQ2w"))
        code, out, _ = self.run_cli(self.root, "--min-confidence", "high")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("no leaks found", out)

    def test_max_findings_hides_the_tail(self):
        lines = "".join('t%d = "%s"\n' % (i, GITHUB_TOKEN) for i in range(20))
        self.write("many.py", lines)
        _, out, _ = self.run_cli(self.root, "--max-findings", "3", "--no-color")
        self.assertIn("more findings hidden", out)

    def test_multiple_paths(self):
        first = os.path.join(self.root, "one")
        second = os.path.join(self.root, "two")
        os.makedirs(first)
        os.makedirs(second)
        self.write(os.path.join("one", "a.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        self.write(os.path.join("two", "b.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        code, out, _ = self.run_cli(first, second, "-f", "json")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertEqual(json.loads(out)["summary"]["findings"], 2)


if __name__ == "__main__":
    unittest.main()
