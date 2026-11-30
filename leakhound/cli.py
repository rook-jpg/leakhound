"""Command line interface for leakhound."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional, Sequence

from . import __version__
from .report import colour_supported, render
from .rules import CONFIDENCE_NAMES, describe_rules
from .scanner import Scanner, merge_results

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

EPILOG = """\
examples:
  leakhound                        scan the current directory
  leakhound src/ config/           scan specific paths
  leakhound --git-history          also scan every commit in the repository
  leakhound -f sarif -o out.sarif  write a SARIF file for GitHub code scanning
  leakhound --fail-on medium       fail the build on medium confidence findings

exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  an error stopped the scan
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakhound",
        description=(
            "Offline secret scanner for source trees and git history. "
            "Pure Python, no dependencies, runs on macOS, Windows, Kali and Android/Termux."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="files or directories to scan (default: the current directory)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of standard output",
    )
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "none"),
        default="high",
        help="lowest confidence that fails the run (default: high)",
    )
    parser.add_argument(
        "--min-confidence",
        choices=CONFIDENCE_NAMES,
        default="low",
        help="lowest confidence to report at all (default: low)",
    )
    parser.add_argument(
        "--git-history",
        action="store_true",
        help="also scan added lines in every commit reachable from HEAD",
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=2_000_000,
        metavar="BYTES",
        help="skip files larger than this (default: 2000000)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="skip paths matching this glob (repeatable)",
    )
    parser.add_argument(
        "--rule",
        action="append",
        default=[],
        metavar="ID",
        dest="rules",
        help="only run these rule ids (repeatable; see --list-rules)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every detection rule and exit",
    )
    parser.add_argument(
        "--no-entropy",
        action="store_true",
        help="disable the generic high entropy sweep",
    )
    parser.add_argument(
        "--no-ignore-file",
        action="store_true",
        help="do not read .leakhoundignore",
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="show full secret values instead of masking them",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colour",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=50,
        metavar="N",
        help="show at most N findings in text output, 0 for all (default: 50)",
    )
    parser.add_argument(
        "--max-history-lines",
        type=int,
        default=400_000,
        metavar="N",
        help="cap the git history scan (default: 400000)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="print nothing, use the exit code only",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"leakhound {__version__}",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for line in describe_rules():
            print(line)
        return EXIT_CLEAN

    try:
        scanner = Scanner(
            min_confidence=args.min_confidence,
            exclude=args.exclude,
            max_file_size=args.max_file_size,
            scan_entropy=not args.no_entropy,
            rule_ids=args.rules or None,
            respect_ignore_file=not args.no_ignore_file,
            max_history_lines=args.max_history_lines,
        )
    except ValueError as exc:
        print(f"leakhound: {exc}", file=sys.stderr)
        return EXIT_ERROR

    results = [scanner.scan_paths(args.paths)]
    if args.git_history:
        for target in args.paths:
            directory = target if os.path.isdir(target) else os.path.dirname(target) or "."
            results.append(scanner.scan_git_history(directory))
    result = merge_results(results)

    colour = not args.no_color and colour_supported()
    report = render(
        args.format,
        result,
        __version__,
        show_secrets=args.no_redact,
        colour=colour,
        max_findings=None if args.max_findings <= 0 else args.max_findings,
    )

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(report + "\n")
        except OSError as exc:
            print(f"leakhound: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if not args.quiet:
            print(f"leakhound: wrote {args.output}", file=sys.stderr)
    elif not args.quiet:
        print(report)

    if result.errors:
        return EXIT_ERROR
    return EXIT_FINDINGS if result.exceeds(args.fail_on) else EXIT_CLEAN


if __name__ == "__main__":  # pragma: no cover
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
