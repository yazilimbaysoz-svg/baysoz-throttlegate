"""Offline request-sequence simulation and deterministic bypass findings.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .identity import Identity, canonical_account, canonical_ip, resolve_identity
from .models import Finding, Limit, Request, Response, Scenario
from .parser import is_sensitive_route
from .rules import RULES

_SENSITIVE = {
    "/login",
    "/signin",
    "/otp",
    "/password",
    "/reset",
    "/token",
    "/register",
    "/auth",
}


@dataclass(slots=True)
class _Bucket:
    stamps: list[float]


def _finding(rule_id: str, message: str, evidence: dict[str, str], request_ids: tuple[str, ...]) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        title=rule.title,
        severity=rule.severity,
        message=message,
        evidence={key: str(value) for key, value in sorted(evidence.items())},
        remediation=rule.remediation,
        request_ids=request_ids,
        cwe=rule.cwe,
    )


def _route_matches(pattern: str, route: str) -> bool:
    if pattern.endswith("*"):
        return route.startswith(pattern[:-1])
    return pattern == route


def _limit_for(route: str, limits: tuple[Limit, ...]) -> Limit | None:
    exact = [limit for limit in limits if _route_matches(limit.route, route)]
    if not exact:
        return None
    return max(exact, key=lambda item: len(item.route))


def _key(identity: Identity, limit: Limit, request: Request) -> str:
    parts: list[str] = []
    for field_name in limit.key_fields:
        if field_name == "client_ip":
            parts.append(f"ip={identity.client_ip}")
        elif field_name == "account":
            parts.append(f"acct={identity.account}")
        elif field_name == "api_key":
            parts.append(f"key={identity.api_key}")
    return "|".join(parts) or f"peer={request.peer}"


def _routine_finding(scenario: Scenario) -> list[Finding]:
    results: list[Finding] = []
    known_routes = {limit.route for limit in scenario.limits}
    for request in scenario.requests:
        if not is_sensitive_route(request.route):
            continue
        if any(_route_matches(route, request.route) for route in known_routes):
            continue
        results.append(
            _finding(
                "TG-LIMIT-005",
                f"Sensitive route {request.route!r} has no declared throttle rule.",
                {"route": request.route, "request_id": request.request_id},
                (request.request_id,),
            )
        )
    for limit in scenario.limits:
        if limit.threshold <= 0 or limit.window_seconds <= 0 or limit.nodes <= 0:
            results.append(
                _finding(
                    "TG-LIMIT-006",
                    f"Limit for {limit.route!r} has non-positive configuration.",
                    {
                        "route": limit.route,
                        "threshold": limit.threshold,
                        "window_seconds": limit.window_seconds,
                    },
                    (),
                )
            )
    return results


def _identity_findings(scenario: Scenario, identities: dict[str, Identity]) -> list[Finding]:
    results: list[Finding] = []
    for request in scenario.requests:
        identity = identities[request.request_id]
        if identity.spoofed_forwarded:
            results.append(
                _finding(
                    "TG-IP-001",
                    f"Untrusted peer {request.peer!r} supplied a client-IP header that the guard honors.",
                    {
                        "peer": request.peer,
                        "route": request.route,
                        "forwarded": ",".join(
                            str(value) for key, value in request.headers.items() if "forward" in key.lower() or "real-ip" in key.lower()
                        ),
                    },
                    (request.request_id,),
                )
            )
        if identity.ambiguous_forwarded:
            results.append(
                _finding(
                    "TG-IP-003",
                    "Request carries repeated client-IP headers with distinct parsing outcomes.",
                    {"peer": request.peer, "header_count": "multiple"},
                    (request.request_id,),
                )
            )
        if identity.mapped_ip or identity.zoned_ip:
            results.append(
                _finding(
                    "TG-IP-004",
                    "Address representation requires canonicalization before keying.",
                    {"peer": request.peer, "observed": identity.client_ip, "canonical": canonical_ip(identity.client_ip)},
                    (request.request_id,),
                )
            )
        if identity.oversized_field:
            results.append(
                _finding(
                    "TG-KEY-003",
                    "Untrusted identity field exceeds the bounded validation length.",
                    {"account_length": len(request.account), "api_key_length": len(request.api_key)},
                    (request.request_id,),
                )
            )
        if request.api_key and len(request.api_key) <= 12:
            results.append(
                _finding(
                    "TG-KEY-002",
                    "Short credential material is accepted as a guard key input.",
                    {"api_key_length": len(request.api_key)},
                    (request.request_id,),
                )
            )
    return results


def _simulate_limits(scenario: Scenario, identities: dict[str, Identity]) -> list[Finding]:
    results: list[Finding] = []
    buckets: dict[tuple[str, str], _Bucket] = defaultdict(lambda: _Bucket([]))
    node_counts: dict[tuple[str, str, int], int] = defaultdict(int)
    canonical_seen: dict[tuple[str, str], set[str]] = defaultdict(set)
    exceeded: set[tuple[str, str]] = set()
    drifted: set[tuple[str, str]] = set()
    raced: set[tuple[str, str]] = set()
    ttl_flagged: set[str] = set()
    node_ids = range(max((limit.nodes for limit in scenario.limits), default=1))

    for index, request in enumerate(scenario.requests):
        limit = _limit_for(request.route, scenario.limits)
        if limit is None:
            continue
        identity = identities[request.request_id]
        key = _key(identity, limit, request)
        canonical = canonical_account(request.account) if "account" in limit.key_fields else canonical_ip(identity.client_ip)
        seen = canonical_seen[(limit.route, key)]
        seen.add(canonical)

        node = node_ids[index % limit.nodes] if node_ids else 0
        bucket = buckets[(limit.route, key)]
        window_start = request.timestamp - limit.window_seconds
        bucket.stamps = [stamp for stamp in bucket.stamps if stamp > window_start]
        if limit.counter_ttl_seconds and limit.counter_ttl_seconds < limit.window_seconds:
            bucket.stamps = [stamp for stamp in bucket.stamps if request.timestamp - stamp <= limit.counter_ttl_seconds]
        in_window = len(bucket.stamps)
        effective = in_window * limit.nodes if limit.sync_mode in {"none", "eventual"} else in_window
        if limit.check_then_increment:
            effective += max(1, limit.nodes - 1)
        if in_window >= limit.threshold and (limit.route, key) not in exceeded:
            exceeded.add((limit.route, key))
            results.append(
                _finding(
                    "TG-LIMIT-001",
                    f"Effective attempts {effective} exceed threshold {limit.threshold} on {limit.route!r}.",
                    {
                        "route": limit.route,
                        "identity": key,
                        "effective": effective,
                        "threshold": limit.threshold,
                    },
                    (request.request_id,),
                )
            )
        bucket.stamps.append(request.timestamp)
        node_counts[(limit.route, key, node)] += 1

        if limit.sync_mode in {"none", "eventual"} and limit.nodes > 1:
            counts = [node_counts[(limit.route, key, value)] for value in node_ids]
            if max(counts, default=0) >= limit.threshold and (limit.route, key) not in drifted:
                drifted.add((limit.route, key))
                results.append(
                    _finding(
                        "TG-LIMIT-002",
                        f"Node-local counters drifted beyond threshold on {limit.route!r}.",
                        {"route": limit.route, "nodes": limit.nodes, "sync_mode": limit.sync_mode},
                        (request.request_id,),
                    )
                )
        if limit.check_then_increment and in_window == limit.threshold - 1 and (limit.route, key) not in raced:
            raced.add((limit.route, key))
            results.append(
                _finding(
                    "TG-LIMIT-003",
                    f"Check-then-increment admits a concurrent burst on {limit.route!r}.",
                    {"route": limit.route, "nodes": limit.nodes},
                    (request.request_id,),
                )
            )
        if (
            limit.counter_ttl_seconds
            and limit.counter_ttl_seconds < limit.window_seconds
            and limit.route not in ttl_flagged
        ):
            ttl_flagged.add(limit.route)
            results.append(
                _finding(
                    "TG-LIMIT-004",
                    f"Counter TTL expires before the configured window on {limit.route!r}.",
                    {
                        "route": limit.route,
                        "ttl_seconds": limit.counter_ttl_seconds,
                        "window_seconds": limit.window_seconds,
                    },
                    (request.request_id,),
                )
            )
    return results


def _response_findings(scenario: Scenario) -> list[Finding]:
    results: list[Finding] = []
    if scenario.guard.emit_rate_limit_headers is False:
        results.append(
            _finding(
                "TG-RESP-002",
                "Guard is configured to omit RateLimit headers.",
                {"setting": "emit_rate_limit_headers=false"},
                (),
            )
        )
    for request, response in zip(scenario.requests, scenario.responses, strict=False):
        lowered = {key.lower(): value for key, value in response.headers.items()}
        if response.status == 429 and "retry-after" not in lowered:
            results.append(
                _finding(
                    "TG-RESP-001",
                    "Throttled response is missing Retry-After.",
                    {"request_id": request.request_id, "status": response.status},
                    (request.request_id,),
                )
            )
        if scenario.guard.emit_rate_limit_headers and "ratelimit-limit" not in lowered:
            results.append(
                _finding(
                    "TG-RESP-002",
                    "Response is missing RateLimit-Limit despite guard configuration.",
                    {"request_id": request.request_id},
                    (request.request_id,),
                )
            )
        if scenario.guard.emit_rate_limit_headers and "ratelimit-remaining" not in lowered:
            results.append(
                _finding(
                    "TG-RESP-002",
                    "Response is missing RateLimit-Remaining despite guard configuration.",
                    {"request_id": request.request_id},
                    (request.request_id,),
                )
            )
    return results


def _auth_findings(scenario: Scenario) -> list[Finding]:
    results: list[Finding] = []
    pairs: dict[str, list[tuple[Request, Response]]] = defaultdict(list)
    for request, response in zip(scenario.requests, scenario.responses, strict=False):
        if is_sensitive_route(request.route):
            pairs[request.route].append((request, response))
    comparable = {200, 401, 403}
    seen_enumeration: set[tuple[str, tuple[int, ...], tuple[str, ...]]] = set()
    for route, items in pairs.items():
        for (first_request, first_response), (second_request, second_response) in zip(items, items[1:], strict=False):
            if first_response.status not in comparable or second_response.status not in comparable:
                continue
            same_response = (
                first_response.status == second_response.status and first_response.body == second_response.body
            )
            latency_delta = abs(first_response.latency_ms - second_response.latency_ms)
            if same_response and latency_delta <= 40:
                continue
            statuses = tuple(sorted((first_response.status, second_response.status)))
            bodies = tuple(sorted((first_response.body[:48], second_response.body[:48])))
            marker = (route, statuses, bodies)
            if not scenario.guard.enumeration_safe_responses and marker not in seen_enumeration:
                seen_enumeration.add(marker)
                results.append(
                    _finding(
                        "TG-AUTH-001",
                        f"Auth responses differ on {route!r}, enabling account enumeration.",
                        {
                            "route": route,
                            "first_status": first_response.status,
                            "second_status": second_response.status,
                            "first_body": first_response.body[:48],
                            "second_body": second_response.body[:48],
                        },
                        (first_request.request_id, second_request.request_id),
                    )
                )
            if latency_delta > 40 and same_response and marker not in seen_enumeration:
                seen_enumeration.add(marker)
                results.append(
                    _finding(
                        "TG-AUTH-001",
                        f"Auth latency differential on {route!r} reveals account existence.",
                        {
                            "route": route,
                            "first_latency_ms": first_response.latency_ms,
                            "second_latency_ms": second_response.latency_ms,
                        },
                        (first_request.request_id, second_request.request_id),
                    )
                )
        failures = [item for item in items if item[1].status in {401, 403}]
        if len(failures) >= 5:
            results.append(
                _finding(
                    "TG-AUTH-002",
                    f"{len(failures)} failed authentication attempts were observed without throttling on {route!r}.",
                    {"route": route, "failures": len(failures)},
                    tuple(item[0].request_id for item in failures),
                )
            )
    return results


def _parser_findings(scenario: Scenario, identities: dict[str, Identity]) -> list[Finding]:
    results: list[Finding] = []
    by_identity: dict[tuple[str, str], list[tuple[Request, Identity]]] = defaultdict(list)
    for request in scenario.requests:
        identity = identities[request.request_id]
        limit = _limit_for(request.route, scenario.limits)
        if limit is None:
            continue
        canonical = canonical_account(request.account) if "account" in limit.key_fields else canonical_ip(identity.client_ip)
        by_identity[(limit.route, canonical)].append((request, identity))
    for (route, canonical), items in by_identity.items():
        distinct_keys = {_key(identity, _limit_for(route, scenario.limits), request) for request, identity in items}
        if len(distinct_keys) > 1 and scenario.guard.ip_normalization == "raw":
            client = canonical_ip(items[0][1].client_ip)
            results.append(
                _finding(
                    "TG-IP-002",
                    f"Equivalent client {client!r} produced distinct guard keys on {route!r}.",
                    {"route": route, "identity": client, "distinct_keys": len(distinct_keys)},
                    tuple(item[0].request_id for item in items),
                )
            )
        if len(distinct_keys) > 1 and scenario.guard.account_normalization == "raw":
            results.append(
                _finding(
                    "TG-KEY-001",
                    f"Equivalent account {canonical!r} produced distinct guard keys on {route!r}.",
                    {"route": route, "identity": canonical, "distinct_keys": len(distinct_keys)},
                    tuple(item[0].request_id for item in items),
                )
            )
    return results


def analyze(scenario: Scenario) -> list[Finding]:
    """Run all deterministic checks against one scenario."""
    identities = {
        request.request_id: resolve_identity(request, scenario.guard) for request in scenario.requests
    }
    findings = [
        *_identity_findings(scenario, identities),
        *_parser_findings(scenario, identities),
        *_simulate_limits(scenario, identities),
        *_routine_finding(scenario),
        *_response_findings(scenario),
        *_auth_findings(scenario),
    ]
    unique: dict[tuple[str, tuple[str, ...]], Finding] = {}
    for finding in findings:
        unique.setdefault((finding.rule_id, finding.request_ids), finding)
    return sorted(
        unique.values(),
        key=lambda item: (
            -{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[item.severity],
            item.rule_id,
            item.request_ids,
        ),
    )
