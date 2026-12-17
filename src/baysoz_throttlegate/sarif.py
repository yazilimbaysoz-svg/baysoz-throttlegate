"""SARIF 2.1.0 serialization for deterministic CI gates.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from typing import Any

from .attribution import ATTRIBUTION, PRODUCT_NAME, VERSION
from .models import Finding, Scenario
from .rules import SARIF_LEVEL, RULES


def _rule_descriptor(rule_id: str) -> dict[str, Any]:
    rule = RULES.get(rule_id)
    if rule is None:
        return {"id": rule_id, "name": rule_id}
    return {
        "id": rule.rule_id,
        "name": rule.rule_id.replace("-", "_"),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": f"{rule.title} — {ATTRIBUTION}"},
        "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
        "helpUri": "https://github.com/yazilimbaysoz-svg/baysoz-throttlegate",
        "properties": {
            "security-severity": {
                "critical": "9.5",
                "high": "7.5",
                "medium": "5.5",
                "low": "3.5",
                "info": "1.0",
            }[rule.severity],
            "cwe": rule.cwe,
            "attribution": ATTRIBUTION,
        },
    }


def build_sarif(scenario: Scenario, findings: list[Finding]) -> dict[str, Any]:
    """Create a stable SARIF document from a scenario and its findings."""
    rule_ids = sorted({finding.rule_id for finding in findings})
    results: list[dict[str, Any]] = []
    for finding in findings:
        locations = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"scenario://{scenario.name}/{request_id}"},
                    "region": {"startLine": 1, "startColumn": 1},
                },
                "logicalLocations": [{"name": request_id, "kind": "request"}],
            }
            for request_id in finding.request_ids
        ]
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": SARIF_LEVEL.get(finding.severity, "warning"),
            "message": {"text": finding.message},
            "properties": {
                "attribution": ATTRIBUTION,
                "severity": finding.severity,
                "cwe": finding.cwe,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            },
        }
        if locations:
            result["locations"] = locations
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PRODUCT_NAME,
                        "version": VERSION,
                        "fullName": f"{PRODUCT_NAME} — {ATTRIBUTION}",
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-throttlegate",
                        "rules": [_rule_descriptor(rule_id) for rule_id in rule_ids],
                        "properties": {"attribution": ATTRIBUTION},
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "commandLine": f"{PRODUCT_NAME} scan <scenario>",
                        "properties": {"attribution": ATTRIBUTION},
                    }
                ],
                "properties": {
                    "scenario": scenario.name,
                    "findingCount": len(findings),
                    "attribution": ATTRIBUTION,
                },
                "results": results,
            }
        ],
    }
