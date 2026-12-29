"""Render findings as text, JSON or SARIF (for GitHub code scanning)."""

from __future__ import annotations

import json

from .scanner import ScanResult

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def render_text(result: ScanResult, show_clean: bool = True) -> str:
    lines: list[str] = []
    for finding in result.findings:
        lines.append(
            f"{finding.severity.upper():6} {finding.path}:{finding.line}:{finding.column}  "
            f"{finding.rule_id}  {finding.match}"
        )
        lines.append(f"       {finding.description} (fingerprint {finding.fingerprint})")
    if show_clean:
        if result.findings:
            lines.append("")
        lines.append(
            f"scanned {result.files_scanned} files "
            f"({result.bytes_scanned / 1024:.1f} KiB), skipped {result.files_skipped}; "
            f"{len(result.findings)} finding(s), {len(result.high)} high severity"
        )
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    payload = {
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "bytes_scanned": result.bytes_scanned,
        "finding_count": len(result.findings),
        "high_count": len(result.high),
        "findings": [f.as_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0, so GitHub code scanning can display the findings."""
    rules: dict[str, dict[str, object]] = {}
    results = []
    for finding in result.findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.description},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(finding.severity, "warning")},
            },
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": f"{finding.description}: {finding.match}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {"startLine": finding.line, "startColumn": finding.column},
                        }
                    }
                ],
                "partialFingerprints": {"leakcheck/v1": finding.fingerprint},
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "leakcheck",
                        "informationUri": "https://github.com/YoussefAxiom/leakcheck",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)
