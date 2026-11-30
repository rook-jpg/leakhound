"""Output formats for leakhound: text, JSON and SARIF."""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Optional, Sequence

from . import entropy
from .rules import ALL_RULES, FILE_RULES
from .scanner import Finding, ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
PROJECT_URL = "https://github.com/rook-jpg/leakhound"

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "cyan": "\033[36m",
    "green": "\033[32m",
}

CONFIDENCE_COLOUR = {
    "high": "red",
    "medium": "yellow",
    "low": "blue",
}

SARIF_LEVEL = {
    "high": "error",
    "medium": "warning",
    "low": "note",
}


class Style:
    """Minimal ANSI colour helper that degrades to plain text."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, colour: str) -> str:
        if not self.enabled:
            return text
        return f"{ANSI[colour]}{text}{ANSI['reset']}"


def colour_supported(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.name == "nt":
        # Modern Windows terminals understand ANSI, but only when enabled.
        return bool(
            os.environ.get("WT_SESSION")
            or os.environ.get("TERM_PROGRAM")
            or "ANSICON" in os.environ
        )
    return bool(getattr(stream, "isatty", lambda: False)())


def _display_value(finding: Finding, show_secrets: bool) -> str:
    """The value to print. Filenames are not secrets, so they stay readable."""
    if show_secrets or finding.line <= 0:
        return finding.secret
    return entropy.redact(finding.secret)


def _location(finding: Finding) -> str:
    if finding.line <= 0:
        return finding.file
    return f"{finding.file}:{finding.line}:{finding.column}"


def render_text(
    result: ScanResult,
    version: str,
    show_secrets: bool = False,
    colour: bool = True,
    max_findings: Optional[int] = None,
) -> str:
    """Human readable report."""
    style = Style(colour)
    lines: List[str] = []

    grouped: Dict[str, List[Finding]] = {"high": [], "medium": [], "low": []}
    for finding in result.findings:
        grouped.setdefault(finding.confidence, []).append(finding)

    shown = 0
    for confidence in ("high", "medium", "low"):
        bucket = grouped.get(confidence, [])
        if not bucket:
            continue
        bucket.sort(key=lambda f: (f.file, f.line, f.column))
        header = style(f"{confidence.upper()} ({len(bucket)})", CONFIDENCE_COLOUR[confidence])
        lines.append("")
        lines.append(header)
        for finding in bucket:
            if max_findings is not None and shown >= max_findings:
                remaining = sum(len(grouped[c]) for c in ("high", "medium", "low")) - shown
                lines.append(style(f"  ... {remaining} more findings hidden", "dim"))
                shown = -1
                break
            secret = _display_value(finding, show_secrets)
            location = _location(finding)
            tag = f" [{finding.commit}]" if finding.commit else ""
            lines.append(
                f"  {style(finding.rule_id, 'cyan')}  {style(location, 'bold')}{tag}"
            )
            lines.append(f"      {finding.description}")
            lines.append(f"      {style(secret, 'dim')}")
            shown += 1
        if shown == -1:
            break

    if result.findings:
        lines.append("")

    counts = result.count_by_confidence()
    summary = (
        f"{len(result.findings)} finding(s): "
        f"{counts.get('high', 0)} high, {counts.get('medium', 0)} medium, "
        f"{counts.get('low', 0)} low"
    )
    if result.findings:
        summary = style(summary, "red")
    else:
        summary = style("no leaks found", "green")
    lines.append(summary)
    lines.append(
        style(
            f"scanned {result.files_scanned} file(s), "
            f"{result.bytes_scanned / 1024:.1f} KiB"
            + (f", skipped {result.files_skipped}" if result.files_skipped else ""),
            "dim",
        )
    )
    for warning in result.warnings:
        lines.append(style(f"warning: {warning}", "yellow"))
    for error in result.errors:
        lines.append(style(f"error: {error}", "red"))
    if result.findings and not show_secrets:
        lines.append(style("secrets are masked; use --no-redact to show them", "dim"))
    lines.append(style(f"leakhound {version}", "dim"))
    return "\n".join(lines).lstrip("\n")


def render_json(
    result: ScanResult,
    version: str,
    show_secrets: bool = False,
) -> str:
    """Machine readable report."""
    payload = {
        "tool": {"name": "leakhound", "version": version},
        "summary": {
            "findings": len(result.findings),
            "by_confidence": result.count_by_confidence(),
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "bytes_scanned": result.bytes_scanned,
        },
        "findings": [
            {
                "rule_id": finding.rule_id,
                "description": finding.description,
                "confidence": finding.confidence,
                "file": finding.file,
                "line": finding.line,
                "column": finding.column,
                "secret": _display_value(finding, show_secrets),
                "tags": finding.tags,
                **({"commit": finding.commit} if finding.commit else {}),
            }
            for finding in sorted(
                result.findings, key=lambda f: (-f.rank, f.file, f.line)
            )
        ],
        "errors": result.errors,
        "warnings": result.warnings,
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def render_sarif(result: ScanResult, version: str) -> str:
    """SARIF 2.1.0 report, suitable for GitHub code scanning."""
    used_ids = sorted({finding.rule_id for finding in result.findings})
    known = {rule.id: rule for rule in list(ALL_RULES) + list(FILE_RULES)}

    rules = []
    for rule_id in used_ids:
        rule = known.get(rule_id)
        rules.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {
                    "text": rule.description if rule else "High entropy string"
                },
                "helpUri": PROJECT_URL,
                "properties": {
                    "confidence": rule.confidence if rule else "low",
                    "tags": list(rule.tags) if rule else ["entropy"],
                },
            }
        )

    results = []
    for finding in result.findings:
        region = {"startLine": max(finding.line, 1)}
        if finding.column > 0:
            region["startColumn"] = finding.column
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL.get(finding.confidence, "note"),
                "message": {
                    "text": (
                        f"{finding.description}. Value: "
                        f"{_display_value(finding, False)}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "confidence": finding.confidence,
                    **({"commit": finding.commit} if finding.commit else {}),
                },
            }
        )

    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "leakhound",
                        "informationUri": PROJECT_URL,
                        "version": version,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def render(
    fmt: str,
    result: ScanResult,
    version: str,
    show_secrets: bool = False,
    colour: bool = True,
    max_findings: Optional[int] = None,
) -> str:
    if fmt == "json":
        return render_json(result, version, show_secrets)
    if fmt == "sarif":
        return render_sarif(result, version)
    return render_text(result, version, show_secrets, colour, max_findings)
