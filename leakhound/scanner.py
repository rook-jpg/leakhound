"""Filesystem and git-history scanning for leakhound."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import entropy
from .rules import (
    ALL_RULES,
    LOW as LOW_CONFIDENCE,
    CONFIDENCE_RANK,
    FILE_RULES,
    SAFE_FILENAMES,
    Rule,
    rules_at_or_above,
)

#: Directory names that never contain project secrets worth scanning.
DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        ".gradle",
        ".terraform",
        ".next",
        ".nuxt",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "__pycache__",
        "node_modules",
        "bower_components",
        "vendor",
        "Pods",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "target",
        "coverage",
        "htmlcov",
    }
)

#: Extensions that are binary and cannot be scanned as text.
BINARY_EXTENSIONS = frozenset(
    {
        ".7z", ".a", ".avi", ".bmp", ".bz2", ".class", ".db", ".dll", ".dylib",
        ".eot", ".exe", ".flac", ".gif", ".gz", ".ico", ".jar", ".jpeg", ".jpg",
        ".lib", ".mkv", ".mov", ".mp3", ".mp4", ".o", ".obj", ".ogg", ".otf",
        ".pdf", ".png", ".pyc", ".pyo", ".rar", ".so", ".sqlite", ".sqlite3",
        ".tar", ".ttf", ".wav", ".webp", ".woff", ".woff2", ".xz", ".zip",
    }
)

IGNORE_FILE_NAME = ".leakhoundignore"
INLINE_IGNORE = "leakhound:ignore"
ENTROPY_RULE_ID = "high-entropy-string"
#: Only values in a credential position are entropy checked: a quoted literal,
#: or the right hand side of an assignment. Scanning every long token instead
#: makes documentation and URLs far too noisy.
ENTROPY_CANDIDATE = re.compile(
    r"""(?x)
        ['"]([A-Za-z0-9+/=_-]{24,})['"]
      | (?: ^ | [\s=:(,[] )([A-Za-z0-9+/=_-]{24,})(?=$|[\s,;)\]#])
    """
)
PEM_ARMOR = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
MAX_LINE_LENGTH = 20_000


@dataclass
class Finding:
    """One suspected secret at one location."""

    rule_id: str
    description: str
    confidence: str
    file: str
    line: int
    column: int
    secret: str
    tags: List[str] = field(default_factory=list)
    commit: Optional[str] = None
    priority: int = 0

    @property
    def rank(self) -> int:
        return CONFIDENCE_RANK[self.confidence]

    @property
    def redacted(self) -> str:
        return entropy.redact(self.secret)

    def key(self) -> Tuple[str, str, str, int]:
        return (self.rule_id, self.secret, self.file, self.line)


@dataclass
class ScanResult:
    """Aggregate result of a scan."""

    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def count_by_confidence(self) -> Dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.confidence] = counts.get(finding.confidence, 0) + 1
        return counts

    def highest_confidence(self) -> Optional[str]:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.rank).confidence

    def exceeds(self, threshold: str) -> bool:
        """True when any finding is at or above ``threshold``."""
        if threshold == "none":
            return False
        floor = CONFIDENCE_RANK[threshold]
        return any(finding.rank >= floor for finding in self.findings)


def load_ignore_patterns(root: str) -> List[str]:
    """Read ``.leakhoundignore`` from ``root`` if present."""
    path = os.path.join(root, IGNORE_FILE_NAME)
    if not os.path.isfile(path):
        return []
    patterns = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line)
    except OSError:
        return []
    return patterns


def _matches_any(relpath: str, patterns: Iterable[str]) -> bool:
    normalised = relpath.replace(os.sep, "/")
    for pattern in patterns:
        pattern = pattern.replace(os.sep, "/")
        if pattern.endswith("/"):
            if normalised.startswith(pattern) or ("/" + pattern) in ("/" + normalised):
                return True
            continue
        if fnmatch.fnmatch(normalised, pattern):
            return True
        if fnmatch.fnmatch(os.path.basename(normalised), pattern):
            return True
        # A bare directory name should exclude the whole subtree.
        if "/" not in pattern and pattern in normalised.split("/")[:-1]:
            return True
    return False


class Scanner:
    """Walks files (and optionally git history) looking for credentials."""

    def __init__(
        self,
        min_confidence: str = "low",
        exclude: Sequence[str] = (),
        max_file_size: int = 2_000_000,
        max_findings_per_file: int = 200,
        scan_entropy: bool = True,
        rule_ids: Optional[Sequence[str]] = None,
        respect_ignore_file: bool = True,
        max_history_lines: int = 400_000,
    ) -> None:
        if min_confidence not in CONFIDENCE_RANK:
            raise ValueError(f"unknown confidence level: {min_confidence}")
        self.min_confidence = min_confidence
        self.exclude = list(exclude)
        self.max_file_size = max_file_size
        self.max_findings_per_file = max_findings_per_file
        self.scan_entropy = scan_entropy and min_confidence == LOW_CONFIDENCE
        self.respect_ignore_file = respect_ignore_file
        self.max_history_lines = max_history_lines

        rules = rules_at_or_above(min_confidence)
        if rule_ids:
            wanted = set(rule_ids)
            unknown = wanted - {rule.id for rule in ALL_RULES + FILE_RULES}
            if unknown:
                raise ValueError(
                    "unknown rule(s): " + ", ".join(sorted(unknown))
                )
            rules = [rule for rule in rules if rule.id in wanted]
        self.rules: List[Rule] = rules
        self.file_rules: List[Rule] = [
            rule for rule in FILE_RULES if rule.rank >= CONFIDENCE_RANK[min_confidence]
        ]
        if rule_ids:
            wanted = set(rule_ids)
            self.file_rules = [rule for rule in self.file_rules if rule.id in wanted]
            if ENTROPY_RULE_ID not in wanted:
                self.scan_entropy = False

    # -- path walking ------------------------------------------------------

    def _iter_files(
        self, root: str, patterns: Sequence[str]
    ) -> Iterator[Tuple[str, str]]:
        cwd = os.getcwd()
        for current, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in DEFAULT_EXCLUDED_DIRS
            )
            for name in sorted(filenames):
                full = os.path.join(current, name)
                relpath = os.path.relpath(full, root)
                # Match against the path relative to the scan root and, when the
                # target is a subdirectory, against the path relative to the
                # working directory so repository level ignore rules still apply.
                cwd_relpath = os.path.relpath(full, cwd)
                if (
                    _matches_any(relpath, patterns)
                    or _matches_any(relpath, self.exclude)
                    or _matches_any(cwd_relpath, patterns)
                ):
                    continue
                yield full, relpath

    # -- single file -------------------------------------------------------

    def _filename_findings(self, relpath: str) -> List[Finding]:
        basename = os.path.basename(relpath.replace(os.sep, "/"))
        if basename in SAFE_FILENAMES:
            return []
        findings = []
        for rule in self.file_rules:
            if rule.pattern.search(basename):
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        description=rule.description,
                        confidence=rule.confidence,
                        file=relpath.replace(os.sep, "/"),
                        line=0,
                        column=1,
                        secret=basename,
                        tags=list(rule.tags),
                    )
                )
        return findings

    def _read_text(self, path: str) -> Optional[str]:
        try:
            size = os.path.getsize(path)
        except OSError:
            return None
        if size == 0 or size > self.max_file_size:
            return None
        extension = os.path.splitext(path)[1].lower()
        if extension in BINARY_EXTENSIONS:
            return None
        try:
            with open(path, "rb") as handle:
                chunk = handle.read()
        except OSError:
            return None
        if b"\x00" in chunk[:8192]:
            return None
        return chunk.decode("utf-8", errors="replace")

    def _scan_line(
        self, line: str, relpath: str, number: int, seen: set
    ) -> List[Finding]:
        if INLINE_IGNORE in line:
            return []
        if len(line) > MAX_LINE_LENGTH:
            line = line[:MAX_LINE_LENGTH]
        findings: List[Finding] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(line):
                group = rule.secret_group or 0
                try:
                    secret = match.group(group)
                except IndexError:  # pragma: no cover
                    continue
                if not secret:
                    continue
                if len(secret) < rule.min_length:
                    continue
                if entropy.is_placeholder(secret):
                    continue
                if rule.min_entropy is not None:
                    if entropy.shannon_entropy(secret) < rule.min_entropy:
                        continue
                try:
                    column = match.start(group) + 1
                except IndexError:  # pragma: no cover
                    column = match.start() + 1
                key = (rule.id, secret, relpath, number)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        description=rule.description,
                        confidence=rule.confidence,
                        file=relpath,
                        line=number,
                        column=column,
                        secret=secret,
                        tags=list(rule.tags),
                        priority=rule.priority,
                    )
                )
        if self.scan_entropy:
            findings.extend(self._entropy_findings(line, relpath, number, seen, findings))
        return findings

    def _entropy_findings(
        self,
        line: str,
        relpath: str,
        number: int,
        seen: set,
        existing: List[Finding],
    ) -> List[Finding]:
        covered = {finding.secret for finding in existing}
        findings = []
        for match in ENTROPY_CANDIDATE.finditer(line):
            token = match.group(1) or match.group(2)
            if not token or token in covered:
                continue
            if not entropy.has_mixed_classes(token):
                continue
            if not entropy.looks_random(
                token, min_length=24, min_entropy=4.3, min_distinct=12
            ):
                continue
            key = (ENTROPY_RULE_ID, token, relpath, number)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=ENTROPY_RULE_ID,
                    description="High entropy string that may be a secret",
                    confidence="low",
                    file=relpath,
                    line=number,
                    column=match.start() + 1,
                    secret=token,
                    tags=["entropy"],
                )
            )
        return findings

    def scan_file(
        self,
        path: str,
        relpath: Optional[str] = None,
        text: Optional[str] = None,
    ) -> List[Finding]:
        relpath = (relpath or os.path.basename(path)).replace(os.sep, "/")
        findings = self._filename_findings(relpath)
        if text is None:
            text = self._read_text(path)
        if text is None:
            return findings
        seen: set = set()
        for number, line in enumerate(text.splitlines(), start=1):
            if len(findings) >= self.max_findings_per_file:
                break
            findings.extend(self._scan_line(line, relpath, number, seen))
        findings = dedupe_findings(findings)
        # A PEM block already explains the base64 body, so drop the entropy
        # noise that the same file would otherwise produce.
        if any(f.rule_id == "private-key-block" for f in findings) or PEM_ARMOR.search(text):
            findings = [f for f in findings if f.rule_id != ENTROPY_RULE_ID]
        return findings[: self.max_findings_per_file]

    # -- trees -------------------------------------------------------------

    def scan_paths(self, paths: Sequence[str]) -> ScanResult:
        result = ScanResult()
        # Patterns are discovered from the directory you run in as well as from
        # each scan root, so `leakhound tests/` still honours the repository's
        # own .leakhoundignore.
        cwd_patterns: List[str] = []
        if self.respect_ignore_file:
            cwd_patterns = load_ignore_patterns(os.getcwd())
        for target in paths:
            if os.path.isfile(target):
                relpath = os.path.basename(target)
                try:
                    size = os.path.getsize(target)
                except OSError as exc:
                    result.errors.append(f"{target}: {exc}")
                    continue
                if size > self.max_file_size:
                    result.files_skipped += 1
                    continue
                text = self._read_text(target)
                result.findings.extend(self.scan_file(target, relpath, text=text))
                if text is not None:
                    result.files_scanned += 1
                    result.bytes_scanned += size
                continue
            if not os.path.isdir(target):
                result.errors.append(f"not found: {target}")
                continue
            root = os.path.abspath(target)
            patterns = list(cwd_patterns)
            if self.respect_ignore_file:
                for pattern in load_ignore_patterns(root):
                    if pattern not in patterns:
                        patterns.append(pattern)
            for full, relpath in self._iter_files(root, patterns):
                try:
                    size = os.path.getsize(full)
                except OSError as exc:
                    result.errors.append(f"{relpath}: {exc}")
                    continue
                if size > self.max_file_size:
                    result.files_skipped += 1
                    continue
                text = self._read_text(full)
                try:
                    findings = self.scan_file(full, relpath, text=text)
                except OSError as exc:
                    result.errors.append(f"{relpath}: {exc}")
                    continue
                if text is not None:
                    result.files_scanned += 1
                    result.bytes_scanned += size
                elif not findings:
                    result.files_skipped += 1
                result.findings.extend(findings)
        return result

    # -- git history -------------------------------------------------------

    def scan_git_history(self, repo_dir: str) -> ScanResult:
        result = ScanResult()
        if shutil.which("git") is None:
            result.errors.append(
                "git is not installed, so --git-history was skipped. "
                "Install git or run without --git-history."
            )
            return result
        check = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
        )
        if check.returncode != 0:
            result.errors.append(f"not a git repository: {repo_dir}")
            return result

        command = [
            "git", "-C", repo_dir, "log", "--all", "-p", "--unified=0",
            "--no-color", "--no-ext-diff", "--format=@@LEAKHOUND@@%H",
        ]
        marker = "@@LEAKHOUND@@"
        seen: set = set()
        commit = "unknown"
        current_file = "unknown"
        scanned = 0
        truncated = False

        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except OSError as exc:  # pragma: no cover
            result.errors.append(f"could not run git: {exc}")
            return result

        assert process.stdout is not None
        for raw in process.stdout:
            scanned += 1
            if scanned > self.max_history_lines:
                truncated = True
                process.kill()
                break
            line = raw.rstrip("\n")
            if line.startswith(marker):
                commit = line[len(marker):][:12]
                continue
            if line.startswith("+++ "):
                target = line[4:].strip()
                if target.startswith("b/"):
                    target = target[2:]
                current_file = target
                continue
            if not line.startswith("+") or line.startswith("+++"):
                continue
            content = line[1:]
            if len(content) > MAX_LINE_LENGTH:
                content = content[:MAX_LINE_LENGTH]
            findings = self._scan_line(
                content, current_file, 0, seen
            )
            for finding in findings:
                finding.commit = commit
            result.findings.extend(findings)
        try:
            process.stdout.close()
        except OSError:  # pragma: no cover
            pass
        process.wait()
        if truncated:
            result.warnings.append(
                f"git history scan stopped after {self.max_history_lines} lines; "
                "raise --max-history-lines to go further"
            )
        return result


def dedupe_findings(findings: Sequence[Finding]) -> List[Finding]:
    """Drop duplicate reports of the same value at the same location.

    Two rules can describe one credential (a database URL is also a URL with
    embedded credentials). Keep the most specific one.
    """
    best: Dict[Tuple[str, int, str], Finding] = {}
    order: List[Tuple[str, int, str]] = []
    for finding in findings:
        key = (finding.file, finding.line, finding.secret)
        current = best.get(key)
        if current is None:
            best[key] = finding
            order.append(key)
            continue
        if (finding.priority, finding.rank) > (current.priority, current.rank):
            best[key] = finding
    return [best[key] for key in order]


def merge_results(results: Sequence[ScanResult]) -> ScanResult:
    """Combine several scan results into one."""
    merged = ScanResult()
    for result in results:
        merged.findings.extend(result.findings)
        merged.files_scanned += result.files_scanned
        merged.files_skipped += result.files_skipped
        merged.bytes_scanned += result.bytes_scanned
        merged.errors.extend(result.errors)
        merged.warnings.extend(result.warnings)
    merged.findings = dedupe_findings(merged.findings)
    return merged
