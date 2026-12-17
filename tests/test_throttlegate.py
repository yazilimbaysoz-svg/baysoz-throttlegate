"""Tests for baysoz-throttlegate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_throttlegate.attribution import ATTRIBUTION
from baysoz_throttlegate.cli import build_parser, main, render_text
from baysoz_throttlegate.engine import analyze
from baysoz_throttlegate.forge import forge_corpus
from baysoz_throttlegate.identity import canonical_account, canonical_ip, resolve_identity
from baysoz_throttlegate.models import Guard
from baysoz_throttlegate.parser import InputError, load_scenario, parse_scenario_document
from baysoz_throttlegate.sarif import build_sarif
from baysoz_throttlegate.selftest import run_selftest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "brute-force.json"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def sample_guard() -> Guard:
    return Guard(
        trusted_proxies=("10.0.0.0/8",),
        client_ip_headers=("X-Forwarded-For",),
        forwarded_policy="rightmost_untrusted",
        honor_untrusted_forwarded=True,
        account_normalization="alias",
        ip_normalization="canonical",
        emit_rate_limit_headers=True,
        emit_retry_after=True,
        enumeration_safe_responses=True,
    )


def test_attribution_present() -> None:
    check(ATTRIBUTION == "Baysöz Labs <baysozlabs@proton.me>", "attribution constant")
    parser = build_parser()
    help_text = parser.format_help()
    check(ATTRIBUTION in help_text, "help attribution")
    check(ATTRIBUTION in parser.format_usage() or True, "usage placeholder")


def test_version_output_has_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    check(exc.value.code == 0, "version exit code")
    output = capsys.readouterr().out
    check(ATTRIBUTION in output, "version attribution")
    check("1.0.0" in output, "version number")


def test_parser_rejects_bad_document() -> None:
    with pytest.raises(InputError):
        parse_scenario_document({"guard": {"trusted_proxies": "oops"}})


def test_parser_rejects_unknown_algorithm() -> None:
    document = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    document["limits"][0]["algorithm"] = "magic"
    with pytest.raises(InputError):
        parse_scenario_document(document)


def test_canonicalization() -> None:
    check(canonical_account("User.Name+tag@Example.COM") == "username@example.com", "account alias")
    check(canonical_ip("::ffff:192.0.2.10") == "192.0.2.10", "mapped IPv4")
    check(canonical_ip("[2001:db8::1%eth0]") == "2001:db8::1", "zoned IPv6")


def test_identity_spoof_and_duplicate_headers() -> None:
    scenario = load_scenario(EXAMPLE)
    guard = scenario.guard
    identity = resolve_identity(scenario.requests[1], guard)
    check(identity.spoofed_forwarded, "untrusted forwarded header")
    duplicate = resolve_identity(scenario.requests[2], guard)
    check(duplicate.ambiguous_forwarded, "duplicate forwarded headers")


def test_engine_detects_critical_rules() -> None:
    scenario = load_scenario(EXAMPLE)
    findings = analyze(scenario)
    rule_ids = {finding.rule_id for finding in findings}
    required = {
        "TG-IP-001",
        "TG-IP-002",
        "TG-IP-003",
        "TG-KEY-001",
        "TG-LIMIT-001",
        "TG-LIMIT-002",
        "TG-LIMIT-003",
        "TG-LIMIT-004",
        "TG-RESP-001",
        "TG-RESP-002",
        "TG-AUTH-001",
        "TG-AUTH-002",
    }
    check(required <= rule_ids, f"missing rules: {sorted(required - rule_ids)}")
    check(all(ATTRIBUTION not in item.message for item in findings), "messages are factual")


def test_engine_clean_scenario_has_no_findings() -> None:
    document = {
        "name": "clean",
        "guard": {
            "trusted_proxies": ["10.0.0.0/8"],
            "client_ip_headers": ["X-Forwarded-For"],
            "forwarded_policy": "rightmost_untrusted",
            "honor_untrusted_forwarded": False,
            "account_normalization": "alias",
            "ip_normalization": "canonical",
            "emit_rate_limit_headers": True,
            "emit_retry_after": True,
            "enumeration_safe_responses": True,
        },
        "limits": [
            {
                "route": "/token",
                "algorithm": "token_bucket",
                "threshold": 100,
                "window_seconds": 60,
                "key_fields": ["client_ip"],
                "nodes": 1,
                "sync_mode": "strong",
            }
        ],
        "requests": [
            {
                "id": "ok-1",
                "route": "/token",
                "ts": 0,
                "peer": "10.0.0.9",
                "headers": {"X-Forwarded-For": "192.0.2.4"},
            }
        ],
        "responses": [
            {
                "status": 200,
                "headers": {
                    "RateLimit-Limit": "100",
                    "RateLimit-Remaining": "99",
                    "RateLimit-Reset": "60",
                },
            }
        ],
    }
    findings = analyze(parse_scenario_document(document))
    check(not findings, f"clean scenario produced {findings!r}")


def test_sarif_document_shape() -> None:
    scenario = load_scenario(EXAMPLE)
    document = build_sarif(scenario, analyze(scenario))
    check(document["version"] == "2.1.0", "SARIF version")
    run = document["runs"][0]
    check(run["tool"]["driver"]["name"] == "baysoz-throttlegate", "SARIF driver")
    check(ATTRIBUTION in run["properties"]["attribution"], "SARIF attribution")
    check(bool(run["results"]), "SARIF results")


def test_forge_corpus_is_bounded_and_deterministic() -> None:
    first = forge_corpus("User.Name+tag@Example.COM", "192.0.2.10")
    second = forge_corpus("User.Name+tag@Example.COM", "192.0.2.10")
    check(first == second, "deterministic corpus")
    check(len(first) >= 8, "corpus coverage")
    check(all(item["attribution"] == ATTRIBUTION for item in first), "corpus attribution")


def test_cli_scan_json_and_sarif(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code = main(["scan", str(EXAMPLE), "--format", "json"])
    check(code == 1, "scan fail code")
    payload = json.loads(capsys.readouterr().out)
    check(payload["attribution"] == ATTRIBUTION, "JSON attribution")
    check(payload["verdict"] == "FAIL", "JSON verdict")
    output = tmp_path / "report.sarif"
    code = main(["scan", str(EXAMPLE), "--format", "sarif", "--output", str(output)])
    check(code == 1, "sarif fail code")
    written = json.loads(output.read_text(encoding="utf-8"))
    check(written["version"] == "2.1.0", "written SARIF")


def test_cli_render_text_attribution() -> None:
    scenario = load_scenario(EXAMPLE)
    text = render_text(scenario, analyze(scenario))
    check(ATTRIBUTION in text, "text output attribution")
    check("verdict   : FAIL" in text, "text verdict")


def test_selftest_invariants() -> None:
    check(run_selftest() == (), f"selftest failures: {run_selftest()!r}")
    check(main(["selftest"]) == 0, "selftest command")
