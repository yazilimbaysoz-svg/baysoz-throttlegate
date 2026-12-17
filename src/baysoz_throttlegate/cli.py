"""Command-line interface for the offline throttle-guard conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .attribution import ATTRIBUTION, PRODUCT_NAME, TAGLINE, VERSION
from .engine import analyze
from .forge import corpus_as_dict
from .identity import canonical_account, resolve_identity
from .models import Scenario
from .parser import InputError, load_scenario
from .rules import RULES, SEVERITY_ORDER
from .sarif import build_sarif
from .selftest import run_selftest

EPILOG = f"{ATTRIBUTION}\n{TAGLINE}. Offline analysis only; no network calls or local models."


def _version_text() -> str:
    return f"{PRODUCT_NAME} {VERSION}\n{ATTRIBUTION}\n{TAGLINE}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="throttlegate",
        description=f"{TAGLINE} by {ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=_version_text())
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan",
        help="analyze an offline rate-limit scenario",
        description=f"Analyze a captured throttle-guard scenario. {ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("path", type=Path, help="scenario JSON file")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--output", type=Path, help="write the report to a file")
    scan.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), default="medium")
    scan.add_argument("--quiet", action="store_true", help="print only the verdict line")

    forge = commands.add_parser(
        "forge",
        help="compile a bounded adversarial bypass corpus",
        description=f"Compile adversarial probes offline. {ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    forge.add_argument("--account", default="User.Name+tag@example.com", help="seed account")
    forge.add_argument("--ip", default="192.0.2.10", help="seed client IP")
    forge.add_argument("--format", choices=("text", "json"), default="text")
    forge.add_argument("--output", type=Path, help="write the probe plan to a file")

    explain = commands.add_parser(
        "explain",
        help="explain canonical identity resolution for one request",
        description=f"Explain guard key resolution. {ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    explain.add_argument("path", type=Path, help="scenario JSON file")
    explain.add_argument("--request", help="request id (defaults to the first request)")

    rules = commands.add_parser(
        "rules",
        help="list the deterministic rule catalogue",
        description=f"List all rules enforced by {PRODUCT_NAME}. {ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rules.add_argument("--format", choices=("text", "json"), default="text")

    commands.add_parser(
        "selftest",
        help="audit embedded release invariants",
        description=f"Audit release invariants. {ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    return parser


def _emit(content: str, output: Path | None) -> None:
    if output is None:
        print(content)
        return
    try:
        output.write_text(content + "\n", encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write {output}: {exc}") from exc


def render_text(scenario: Scenario, findings: list, quiet: bool = False) -> str:
    header = f"{PRODUCT_NAME} {VERSION} — {ATTRIBUTION}"
    if quiet:
        return f"{header} | {scenario.name}: {'FAIL' if findings else 'PASS'} | findings={len(findings)}"
    counts = {
        severity: sum(1 for finding in findings if finding.severity == severity)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    summary = ", ".join(f"{value} {key}" for key, value in counts.items() if value) or "none"
    lines = [
        header,
        f"scenario  : {scenario.name}",
        f"requests  : {len(scenario.requests)}",
        f"verdict   : {'FAIL' if findings else 'PASS'}",
        f"findings  : {len(findings)} [{summary}]",
    ]
    if not findings:
        lines.append("  none — all throttle invariants hold for this scenario")
    for finding in findings:
        lines.append(f"  [{finding.severity.upper():8}] {finding.rule_id} {finding.title}")
        lines.append(f"             {finding.message}")
        if finding.evidence:
            detail = ", ".join(f"{key}={value}" for key, value in sorted(finding.evidence.items()))
            lines.append(f"             evidence: {detail}")
        lines.append(f"             fix: {finding.remediation}")
    lines.append(f"attribution: {ATTRIBUTION}")
    return "\n".join(lines)


def _finding_json(finding: Any) -> dict[str, Any]:
    payload = asdict(finding)
    payload["attribution"] = ATTRIBUTION
    return payload


def _render_rules(format_name: str) -> str:
    if format_name == "json":
        payload = {
            "tool": PRODUCT_NAME,
            "attribution": ATTRIBUTION,
            "rule_count": len(RULES),
            "rules": [asdict(rule) | {"attribution": ATTRIBUTION} for rule in RULES.values()],
        }
        return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    lines = [f"{PRODUCT_NAME} {VERSION} — {ATTRIBUTION}", f"rules: {len(RULES)}", ""]
    for rule in sorted(RULES.values(), key=lambda item: item.rule_id):
        lines.append(f"  {rule.rule_id:<12} {rule.severity.upper():8} {rule.title}")
    lines.append(f"attribution: {ATTRIBUTION}")
    return "\n".join(lines)


def _scan(args: argparse.Namespace) -> int:
    scenario = load_scenario(args.path)
    findings = analyze(scenario)
    if args.format == "sarif":
        content = json.dumps(build_sarif(scenario, findings), indent=2, sort_keys=True, ensure_ascii=False)
    elif args.format == "json":
        payload = {
            "tool": PRODUCT_NAME,
            "version": VERSION,
            "attribution": ATTRIBUTION,
            "scenario": scenario.name,
            "verdict": "FAIL" if findings else "PASS",
            "findings": [_finding_json(finding) for finding in findings],
        }
        content = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    else:
        content = render_text(scenario, findings, quiet=args.quiet)
    _emit(content, args.output)
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[finding.severity] >= threshold for finding in findings):
        return 1
    return 0


def _forge(args: argparse.Namespace) -> int:
    payload = corpus_as_dict(args.account, args.ip)
    if args.format == "json":
        content = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    else:
        lines = [f"{PRODUCT_NAME} {VERSION} — {ATTRIBUTION}", f"probes: {payload['probe_count']}"]
        for probe in payload["probes"]:
            if "probe_id" not in probe:
                continue
            detail = probe.get("account") or probe.get("headers") or probe.get("note", "")
            lines.append(f"  {probe['probe_id']:<12} {probe['technique']:<34} {detail}")
        lines.append(f"attribution: {ATTRIBUTION}")
        content = "\n".join(lines)
    _emit(content, args.output)
    return 0


def _explain(args: argparse.Namespace) -> int:
    scenario = load_scenario(args.path)
    if not scenario.requests:
        raise InputError("scenario has no requests to explain")
    request = next(
        (item for item in scenario.requests if item.request_id == args.request),
        scenario.requests[0],
    )
    identity = resolve_identity(request, scenario.guard)
    payload = {
        "tool": PRODUCT_NAME,
        "attribution": ATTRIBUTION,
        "request_id": request.request_id,
        "peer": request.peer,
        "resolved_client_ip": identity.client_ip,
        "account": identity.account,
        "canonical_account": canonical_account(request.account),
        "credential_key": identity.api_key,
        "spoofed_forwarded": identity.spoofed_forwarded,
        "ambiguous_forwarded": identity.ambiguous_forwarded,
        "mapped_ip": identity.mapped_ip,
        "zoned_ip": identity.zoned_ip,
        "oversized_field": identity.oversized_field,
    }
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "forge":
            return _forge(args)
        if args.command == "explain":
            return _explain(args)
        if args.command == "rules":
            print(_render_rules(args.format))
            return 0
        failures = run_selftest()
        for failure in failures:
            print(f"FAIL: {failure}")
        if failures:
            return 1
        print(f"UNANIMOUS PASS — all embedded invariants hold. {ATTRIBUTION}")
        return 0
    except InputError as exc:
        print(f"error: {exc} — {ATTRIBUTION}", file=sys.stderr)
        return 2
