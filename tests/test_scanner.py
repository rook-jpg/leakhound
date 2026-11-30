"""Scanner behaviour tests: walking, ignoring, dedupe and git history."""

import os
import shutil
import subprocess
import tempfile
import unittest

from leakhound.scanner import Scanner, merge_results, dedupe_findings

ALNUM = "Zx9Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0k"
GITHUB_TOKEN = "ghp" + "_" + (ALNUM * 2)[:36]


def write(path, content, binary=False):
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    mode = "wb" if binary else "w"
    with open(path, mode) as handle:
        handle.write(content)


class TempTreeTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def scan(self, **kwargs):
        return Scanner(**kwargs).scan_paths([self.root])


class WalkingTests(TempTreeTest):
    def test_finds_secret_in_nested_directory(self):
        write(self.path("a", "b", "config.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        result = self.scan()
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].file, os.path.join("a", "b", "config.py").replace(os.sep, "/"))
        self.assertEqual(result.findings[0].line, 1)

    def test_skips_default_excluded_directories(self):
        write(self.path("node_modules", "pkg", "index.js"), 'token = "%s"\n' % GITHUB_TOKEN)
        write(self.path(".git", "config"), 'token = "%s"\n' % GITHUB_TOKEN)
        self.assertEqual(self.scan().findings, [])

    def test_skips_binary_files(self):
        write(self.path("blob.bin"), b"\x00\x01" + GITHUB_TOKEN.encode(), binary=True)
        self.assertEqual(self.scan().findings, [])

    def test_skips_oversized_files(self):
        write(self.path("big.py"), "x = 1\n" * 5000)
        result = self.scan(max_file_size=100)
        self.assertEqual(result.findings, [])
        self.assertGreaterEqual(result.files_skipped, 1)

    def test_counts_scanned_files(self):
        write(self.path("one.py"), "a = 1\n")
        write(self.path("two.py"), "b = 2\n")
        result = self.scan()
        self.assertEqual(result.files_scanned, 2)

    def test_missing_path_is_reported_as_error(self):
        result = Scanner().scan_paths([self.path("does-not-exist")])
        self.assertTrue(result.errors)

    def test_single_file_target(self):
        target = self.path("single.py")
        write(target, 'token = "%s"\n' % GITHUB_TOKEN)
        result = Scanner().scan_paths([target])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].file, "single.py")


class IgnoreTests(TempTreeTest):
    def test_leakhoundignore_file(self):
        write(self.path(".leakhoundignore"), "# comment\nfixtures/\n*.lock\n")
        write(self.path("fixtures", "leak.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        write(self.path("deps.lock"), 'token = "%s"\n' % GITHUB_TOKEN)
        write(self.path("real.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        result = self.scan()
        self.assertEqual([f.file for f in result.findings], ["real.py"])

    def test_ignore_file_can_be_disabled(self):
        write(self.path(".leakhoundignore"), "fixtures/\n")
        write(self.path("fixtures", "leak.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        result = self.scan(respect_ignore_file=False)
        self.assertEqual(len(result.findings), 1)

    def test_inline_ignore_comment(self):
        write(self.path("config.py"), 'token = "%s"  # leakhound:ignore\n' % GITHUB_TOKEN)
        self.assertEqual(self.scan().findings, [])

    def test_ignore_file_applies_when_a_subdirectory_is_the_target(self):
        write(self.path(".leakhoundignore"), "tests/\n")
        write(self.path("tests", "leak.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        write(self.path("src", "real.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            result = Scanner().scan_paths([os.path.join(self.root, "tests"), os.path.join(self.root, "src")])
        finally:
            os.chdir(cwd)
        self.assertEqual([f.file for f in result.findings], ["real.py"])

    def test_exclude_option(self):
        write(self.path("skip", "leak.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        write(self.path("keep.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        result = self.scan(exclude=["skip"])
        self.assertEqual([f.file for f in result.findings], ["keep.py"])


class DedupeTests(TempTreeTest):
    def test_database_url_reports_once(self):
        write(
            self.path("db.py"),
            'url = "postgresql://admin:' + ALNUM[:12] + '@db.internal:5432/app"\n',
        )
        findings = self.scan().findings
        ids = [f.rule_id for f in findings]
        self.assertEqual(ids.count("database-url-with-password"), 1)
        self.assertNotIn("basic-auth-url", ids)

    def test_dedupe_prefers_higher_priority(self):
        from leakhound.scanner import Finding

        low = Finding("broad", "broad", "medium", "f.py", 1, 1, "value", priority=0)
        specific = Finding(
            "narrow", "narrow", "medium", "f.py", 1, 1, "value", priority=10
        )
        self.assertEqual([f.rule_id for f in dedupe_findings([low, specific])], ["narrow"])

    def test_same_secret_on_different_lines_is_kept(self):
        write(self.path("a.py"), 'a = "%s"\nb = "%s"\n' % (GITHUB_TOKEN, GITHUB_TOKEN))
        self.assertEqual(len(self.scan().findings), 2)


class EntropySweepTests(TempTreeTest):
    def test_high_entropy_quoted_value_is_flagged(self):
        write(self.path("blob.py"), 'blob = "%s"\n' % ("Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0kA9sX4zQ2w"))
        ids = {f.rule_id for f in self.scan().findings}
        self.assertIn("high-entropy-string", ids)

    def test_entropy_can_be_disabled(self):
        write(self.path("blob.py"), 'blob = "%s"\n' % ("Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0kA9sX4zQ2w"))
        ids = {f.rule_id for f in self.scan(scan_entropy=False).findings}
        self.assertNotIn("high-entropy-string", ids)

    def test_pem_body_is_not_reported_as_entropy(self):
        write(
            self.path("cert.pem"),
            "-----BEGIN CERTIFICATE-----\n"
            + "MIIDpDCCAoygAwIBAgIUQt0yyZmppkHKNx4aXRrmD5tvjbswDQYJKoZIhvcNAQEL\n"
            + "-----END CERTIFICATE-----\n",
        )
        ids = {f.rule_id for f in self.scan().findings}
        self.assertNotIn("high-entropy-string", ids)


class ConfidenceTests(TempTreeTest):
    def test_min_confidence_filters_low(self):
        write(self.path("blob.py"), 'blob = "%s"\n' % ("Kq2LmP4nR7tW1yU5vB8cD3fG6hJ0kA9sX4zQ2w"))
        result = self.scan(min_confidence="high")
        self.assertEqual(result.findings, [])

    def test_exceeds_threshold(self):
        write(self.path("c.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        result = self.scan()
        self.assertTrue(result.exceeds("high"))
        self.assertFalse(result.exceeds("none"))

    def test_highest_confidence(self):
        write(self.path("c.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        self.assertEqual(self.scan().highest_confidence(), "high")

    def test_unknown_confidence_raises(self):
        with self.assertRaises(ValueError):
            Scanner(min_confidence="critical")

    def test_unknown_rule_raises(self):
        with self.assertRaises(ValueError):
            Scanner(rule_ids=["not-a-rule"])

    def test_rule_filter(self):
        write(self.path("c.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        result = self.scan(rule_ids=["aws-access-key-id"])
        self.assertEqual(result.findings, [])


class MaxFindingsTests(TempTreeTest):
    def test_findings_are_capped_per_file(self):
        lines = "".join('t%d = "%s"\n' % (i, GITHUB_TOKEN) for i in range(50))
        write(self.path("many.py"), lines)
        result = self.scan(max_findings_per_file=5)
        self.assertEqual(len(result.findings), 5)


@unittest.skipIf(shutil.which("git") is None, "git is not installed")
class GitHistoryTests(TempTreeTest):
    def git(self, *args):
        return subprocess.run(
            ["git", "-C", self.root] + list(args),
            capture_output=True,
            text=True,
            check=True,
        )

    def init_repo(self):
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "leakhound tests")
        self.git("config", "commit.gpgsign", "false")

    def test_secret_removed_from_working_tree_is_found_in_history(self):
        self.init_repo()
        write(self.path("config.py"), 'token = "%s"\n' % GITHUB_TOKEN)
        self.git("add", "config.py")
        self.git("commit", "-q", "-m", "add config")
        write(self.path("config.py"), "token = os.environ['TOKEN']\n")
        self.git("add", "config.py")
        self.git("commit", "-q", "-m", "remove secret")

        tree_result = Scanner().scan_paths([self.root])
        self.assertEqual(tree_result.findings, [])

        history_result = Scanner().scan_git_history(self.root)
        rule_ids = {f.rule_id for f in history_result.findings}
        self.assertIn("github-token", rule_ids)
        self.assertTrue(all(f.commit for f in history_result.findings))

    def test_not_a_git_repo_reports_error(self):
        result = Scanner().scan_git_history(self.root)
        self.assertTrue(result.errors)

    def test_clean_history_has_no_findings(self):
        self.init_repo()
        write(self.path("config.py"), "token = os.environ['TOKEN']\n")
        self.git("add", "config.py")
        self.git("commit", "-q", "-m", "clean")
        self.assertEqual(Scanner().scan_git_history(self.root).findings, [])


class MergeTests(unittest.TestCase):
    def test_merge_sums_counters(self):
        from leakhound.scanner import Finding, ScanResult

        first = ScanResult(
            findings=[Finding("a", "a", "high", "x.py", 1, 1, "v1")],
            files_scanned=2,
            bytes_scanned=100,
        )
        second = ScanResult(
            findings=[Finding("b", "b", "low", "y.py", 2, 1, "v2")],
            files_scanned=3,
            bytes_scanned=50,
            errors=["boom"],
        )
        merged = merge_results([first, second])
        self.assertEqual(len(merged.findings), 2)
        self.assertEqual(merged.files_scanned, 5)
        self.assertEqual(merged.bytes_scanned, 150)
        self.assertEqual(merged.errors, ["boom"])


if __name__ == "__main__":
    unittest.main()
