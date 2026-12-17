"""Embedded release invariants audited by the Supreme Grand Jury Tribunal.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .attribution import ATTRIBUTION, PRODUCT_NAME
from .forge import forge_corpus
from .identity import canonical_account, canonical_ip
from .models import Guard, Limit, Request, Response, Scenario
from .engine import analyze
from .rules import RULES


def _scenario() -> Scenario:
    guard = Guard(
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
    limit = Limit(
        route="/login",
        algorithm="fixed_window",
        threshold=3,
        window_seconds=60,
        key_fields=("account",),
        nodes=2,
        sync_mode="none",
        check_then_increment=True,
        counter_ttl_seconds=10,
    )
    requests = tuple(
        Request(
            request_id=f"inv-{index}",
            route="/login",
            timestamp=float(index),
            peer="203.0.113.9",
            headers={"X-Forwarded-For": "198.51.100.7"},
            account="User.Name+tag@example.com",
        )
        for index in range(5)
    )
    responses = tuple(Response(status=429, headers={}, body="slow down") for _ in requests)
    return Scenario(name="selftest", guard=guard, limits=(limit,), requests=requests, responses=responses)


def run_selftest() -> tuple[str, ...]:
    """Return descriptions of every invariant that fails."""
    failures: list[str] = []
    if PRODUCT_NAME != "baysoz-throttlegate":
        failures.append("product identity mismatch")
    if ATTRIBUTION != "Baysöz Labs <baysozlabs@proton.me>":
        failures.append("attribution mismatch")
    if len(RULES) < 16:
        failures.append("rule catalogue incomplete")
    if canonical_account("User.Name+tag@Example.COM") != "username@example.com":
        failures.append("account normalization invariant failed")
    if canonical_ip("::ffff:192.0.2.10") != "192.0.2.10":
        failures.append("IP canonicalization invariant failed")
    corpus = forge_corpus("User.Name+tag@Example.COM", "192.0.2.10")
    if len(corpus) < 8:
        failures.append("adversarial corpus is incomplete")
    findings = analyze(_scenario())
    ids = {finding.rule_id for finding in findings}
    required = {
        "TG-IP-001",
        "TG-LIMIT-001",
        "TG-RESP-001",
        "TG-RESP-002",
        "TG-LIMIT-002",
        "TG-LIMIT-003",
        "TG-LIMIT-004",
    }
    missing = required - ids
    if missing:
        failures.append(f"missing invariant findings: {', '.join(sorted(missing))}")
    return tuple(failures)
