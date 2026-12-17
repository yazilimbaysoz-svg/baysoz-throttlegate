"""Deterministic rule catalogue for throttle-guard bypass findings.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    remediation: str


def _rule(rule_id: str, title: str, severity: str, cwe: str, remediation: str) -> Rule:
    return Rule(
        rule_id=rule_id,
        title=title,
        severity=severity,
        cwe=cwe,
        remediation=remediation,
    )


RULES: dict[str, Rule] = {
    rule.rule_id: rule
    for rule in (
        _rule(
            "TG-IP-001",
            "Client IP is taken from a forwarded header supplied by an untrusted peer",
            "critical",
            "CWE-290",
            "Accept client-IP headers only from a peer inside the declared trusted proxy CIDRs; reset the chain at the edge.",
        ),
        _rule(
            "TG-IP-002",
            "Forwarded chain selection disagrees with the canonical client identity",
            "high",
            "CWE-290",
            "Use a single documented chain position (rightmost-untrusted) and reject ambiguous duplicate headers.",
        ),
        _rule(
            "TG-IP-003",
            "Duplicate client-IP headers create parser-profile ambiguity",
            "high",
            "CWE-444",
            "Reject requests with repeated forwarded headers or collapse them through one strict parser before keying.",
        ),
        _rule(
            "TG-IP-004",
            "IPv4-mapped or zone-qualified address escapes IP canonicalization",
            "high",
            "CWE-20",
            "Canonicalize with a single IP parser: unwrap IPv4-mapped IPv6 and strip interface zones before keying.",
        ),
        _rule(
            "TG-KEY-001",
            "Account normalization differential forges a fresh rate-limit bucket",
            "critical",
            "CWE-639",
            "Normalize accounts with NFC, case folding and documented alias rules before they become guard keys.",
        ),
        _rule(
            "TG-KEY-002",
            "API key prefix is used as an unhashed guard key",
            "medium",
            "CWE-340",
            "Key on a salted hash of the full credential and never on a user-controlled prefix.",
        ),
        _rule(
            "TG-KEY-003",
            "Unbounded identity field inflates guard key cardinality",
            "high",
            "CWE-770",
            "Bound, validate and hash untrusted identity fields; drop requests that exceed the declared length.",
        ),
        _rule(
            "TG-LIMIT-001",
            "Effective attempts exceed the configured threshold",
            "critical",
            "CWE-799",
            "Enforce the threshold on the canonical identity in the authoritative counter before dispatch.",
        ),
        _rule(
            "TG-LIMIT-002",
            "Distributed counters drift under eventual synchronization",
            "high",
            "CWE-362",
            "Use a shared strongly-consistent counter or sticky routing with a single authoritative limiter.",
        ),
        _rule(
            "TG-LIMIT-003",
            "Check-then-increment window admits concurrent bursts",
            "high",
            "CWE-367",
            "Perform an atomic increment-and-check in one transaction under a single lock.",
        ),
        _rule(
            "TG-LIMIT-004",
            "Counter TTL resets the budget before the window expires",
            "high",
            "CWE-613",
            "Set counter TTL at or above the full window duration and align it with the reset clock.",
        ),
        _rule(
            "TG-LIMIT-005",
            "Sensitive route is not covered by any throttle rule",
            "high",
            "CWE-770",
            "Add an explicit limit for every authentication, OTP, password-reset and token endpoint.",
        ),
        _rule(
            "TG-LIMIT-006",
            "Window algorithm configuration is invalid",
            "medium",
            "CWE-20",
            "Use a positive integer threshold and window; choose a supported algorithm.",
        ),
        _rule(
            "TG-RESP-001",
            "429 response omits Retry-After",
            "low",
            "CWE-755",
            "Always emit Retry-After with the remaining seconds on throttled responses.",
        ),
        _rule(
            "TG-RESP-002",
            "Rate-limit headers are missing or inconsistent with the configured budget",
            "low",
            "CWE-755",
            "Emit deterministic RateLimit-Limit, RateLimit-Remaining and RateLimit-Reset headers on every response.",
        ),
        _rule(
            "TG-AUTH-001",
            "Authentication response distinguishes unknown accounts",
            "high",
            "CWE-204",
            "Return an identical status, body and latency for valid and invalid account identifiers.",
        ),
        _rule(
            "TG-AUTH-002",
            "Brute-force attempts are not bounded for the account",
            "critical",
            "CWE-307",
            "Lock or exponentially back off after a small number of failed attempts per normalized account.",
        ),
    )
}
