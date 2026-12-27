"""Baysöz Labs <baysozlabs@proton.me> — deterministic text and JSON report rendering."""

from __future__ import annotations

import json
from typing import Any

from .model import ATTRIBUTION, PACKAGE_NAME, Finding


def render_text(
    findings: list[Finding],
    *,
    source: str,
    version: str,
    stats: dict[str, Any],
    gate: str,
    passed: bool,
) -> str:
    errors = sum(f.severity == "error" for f in findings)
    warnings = sum(f.severity == "warning" for f in findings)
    notes = sum(f.severity == "note" for f in findings)
    digest = str(stats.get("canonical_digest", "n/a"))[:16]
    lines = [
        f"{PACKAGE_NAME} {version} — {ATTRIBUTION}",
        f"source: {source}",
        "aggregation: {} | samples: {} | canonical sha256: {}".format(
            stats.get("aggregation", "n/a"), stats.get("samples", 0), digest
        ),
        f"findings: {len(findings)} (errors: {errors}, warnings: {warnings}, notes: {notes})",
        f"gate: {gate} -> {'PASS' if passed else 'FAIL'}",
    ]
    if findings:
        lines.append("")
        for finding in findings:
            lines.append(f"[{finding.severity.upper()}] {finding.rule_id} {finding.title}")
            lines.append(f"  {finding.message}")
            lines.append(f"  fix: {finding.remediation}")
    lines.append("")
    lines.append(f"attribution: {ATTRIBUTION}")
    return "\n".join(lines) + "\n"


def render_json(
    findings: list[Finding],
    *,
    source: str,
    version: str,
    stats: dict[str, Any],
    gate: str,
    passed: bool,
) -> str:
    payload = {
        "tool": PACKAGE_NAME,
        "version": version,
        "attribution": ATTRIBUTION,
        "source": source,
        "stats": stats,
        "gate": gate,
        "passed": passed,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "message": f.message,
                "remediation": f.remediation,
                "cwe": f.cwe,
                "tags": list(f.tags),
                "evidence": f.evidence,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
