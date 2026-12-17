"""Domain models for the offline throttle-guard conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Limit:
    route: str
    algorithm: str
    threshold: int
    window_seconds: int
    key_fields: tuple[str, ...]
    nodes: int = 1
    sync_mode: str = "strong"
    check_then_increment: bool = False
    counter_ttl_seconds: int = 0


@dataclass(frozen=True, slots=True)
class Guard:
    trusted_proxies: tuple[str, ...]
    client_ip_headers: tuple[str, ...]
    forwarded_policy: str
    honor_untrusted_forwarded: bool
    account_normalization: str
    ip_normalization: str
    emit_rate_limit_headers: bool
    emit_retry_after: bool
    enumeration_safe_responses: bool


@dataclass(frozen=True, slots=True)
class Request:
    request_id: str
    route: str
    timestamp: float
    peer: str
    headers: dict[str, str | tuple[str, ...]] = field(default_factory=dict)
    account: str = ""
    api_key: str = ""


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    latency_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    message: str
    evidence: dict[str, str]
    remediation: str
    request_ids: tuple[str, ...] = ()
    cwe: str = ""


@dataclass(frozen=True, slots=True)
class Scenario:
    name: str
    guard: Guard
    limits: tuple[Limit, ...]
    requests: tuple[Request, ...]
    responses: tuple[Response, ...]
