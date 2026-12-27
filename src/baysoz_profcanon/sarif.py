"""Baysöz Labs <baysozlabs@proton.me> — SARIF 2.1.0 report builder."""

from __future__ import annotations

from typing import Any

from .model import ATTRIBUTION, PACKAGE_NAME, Finding
from .rules import RULE_CATALOG

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
ATTRIBUTION_URL = "https://github.com/yazilimbaysoz-svg"


def build_sarif(
    findings: list[Finding],
    *,
    source: str,
    version: str,
    invocation_successful: bool = True,
) -> dict[str, Any]:
    used_ids = sorted({f.rule_id for f in findings} | set(RULE_CATALOG))
    rules: list[dict[str, Any]] = []
    for rule_id in used_ids:
        spec = RULE_CATALOG.get(rule_id)
        if spec is None:
            continue
        rule: dict[str, Any] = {
            "id": rule_id,
            "name": spec.title.replace(" ", "").replace("-", ""),
            "shortDescription": {"text": spec.title},
            "fullDescription": {"text": spec.remediation},
            "defaultConfiguration": {"level": spec.severity},
            "properties": {
                "tags": list(spec.tags),
                "security-severity": {"error": "9.0", "warning": "5.0", "note": "2.0"}.get(
                    spec.severity, "1.0"
                ),
            },
        }
        if spec.cwe:
            rule["properties"]["cwe"] = [spec.cwe]
        if spec.references:
            rule["helpUri"] = spec.references[0]
            rule["properties"]["references"] = list(spec.references)
        rules.append(rule)

    results: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": source},
                "region": {"startLine": 1, "startColumn": 1},
            },
            "logicalLocations": [{"name": f"{finding.rule_id}:finding-{index}"}],
        }
        if finding.byte_offset or "offset" in finding.evidence:
            location["physicalLocation"]["region"] = {
                "byteOffset": finding.byte_offset,
                "byteLength": max(1, finding.byte_length),
            }
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": finding.severity,
            "message": {"text": finding.message},
            "locations": [location],
            "properties": {
                "title": finding.title,
                "remediation": finding.remediation,
                "evidence": finding.evidence,
                "attribution": ATTRIBUTION,
            },
        }
        if finding.cwe:
            result["properties"]["cwe"] = finding.cwe
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PACKAGE_NAME,
                        "version": version,
                        "organization": "Baysöz Labs",
                        "informationUri": ATTRIBUTION_URL,
                        "rules": rules,
                        "properties": {
                            "attribution": ATTRIBUTION,
                            "contact": "baysozlabs@proton.me",
                        },
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": invocation_successful,
                        "properties": {"attribution": ATTRIBUTION},
                    }
                ],
                "results": results,
                "properties": {
                    "attribution": ATTRIBUTION,
                    "source": source,
                    "findingCount": len(findings),
                },
            }
        ],
    }
