"""Strict scenario parsing with deterministic validation errors.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

from .models import Guard, Limit, Request, Response, Scenario


class InputError(ValueError):
    """Raised when a scenario document is malformed."""


_ALGORITHMS = frozenset({"fixed_window", "sliding_window", "token_bucket", "leaky_bucket"})
_SYNC_MODES = frozenset({"strong", "eventual", "none"})
_KEY_FIELDS = frozenset({"client_ip", "account", "api_key"})
_SENSITIVE_ROUTES = ("/login", "/signin", "/otp", "/password", "/token", "/register", "/auth")


def _obj(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError(f"{label} must be an object")
    return value


def _text(value: Any, label: str, *, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise InputError(f"{label} must be a string")
    return value


def _int(value: Any, label: str, *, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise InputError(f"{label} must be an integer")
    return value


def _number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError(f"{label} must be a number")
    return float(value)


def _bool(value: Any, label: str, *, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise InputError(f"{label} must be a boolean")
    return value


def _str_tuple(value: Any, label: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InputError(f"{label} must be an array of strings")
    return tuple(value)


def parse_scenario_document(document: Any) -> Scenario:
    """Validate a decoded JSON document into an immutable scenario."""
    root = _obj(document, "scenario")
    name = _text(root.get("name"), "name", default="unnamed") or "unnamed"

    guard_raw = _obj(root.get("guard", {}), "guard")
    trusted = _str_tuple(guard_raw.get("trusted_proxies"), "guard.trusted_proxies")
    for cidr in trusted:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise InputError(f"invalid guard.trusted_proxies entry {cidr!r}: {exc}") from exc
    guard = Guard(
        trusted_proxies=trusted,
        client_ip_headers=_str_tuple(guard_raw.get("client_ip_headers"), "guard.client_ip_headers"),
        forwarded_policy=_text(
            guard_raw.get("forwarded_policy"), "guard.forwarded_policy", default="rightmost_untrusted"
        ),
        honor_untrusted_forwarded=_bool(
            guard_raw.get("honor_untrusted_forwarded"), "guard.honor_untrusted_forwarded"
        ),
        account_normalization=_text(
            guard_raw.get("account_normalization"), "guard.account_normalization", default="raw"
        ),
        ip_normalization=_text(guard_raw.get("ip_normalization"), "guard.ip_normalization", default="canonical"),
        emit_rate_limit_headers=_bool(guard_raw.get("emit_rate_limit_headers"), "guard.emit_rate_limit_headers", default=True),
        emit_retry_after=_bool(guard_raw.get("emit_retry_after"), "guard.emit_retry_after", default=True),
        enumeration_safe_responses=_bool(
            guard_raw.get("enumeration_safe_responses"), "guard.enumeration_safe_responses", default=True
        ),
    )
    if guard.forwarded_policy not in {
        "rightmost_untrusted",
        "leftmost",
        "first",
        "last",
        "ignore",
    }:
        raise InputError(f"unsupported guard.forwarded_policy {guard.forwarded_policy!r}")
    if guard.account_normalization not in {"raw", "nfc_casefold", "alias"}:
        raise InputError(f"unsupported guard.account_normalization {guard.account_normalization!r}")
    if guard.ip_normalization not in {"canonical", "raw"}:
        raise InputError(f"unsupported guard.ip_normalization {guard.ip_normalization!r}")

    limits: list[Limit] = []
    for index, item in enumerate(root.get("limits", [])):
        raw = _obj(item, f"limits[{index}]")
        route = _text(raw.get("route"), f"limits[{index}].route")
        if not route.startswith("/"):
            raise InputError(f"limits[{index}].route must start with '/'")
        algorithm = _text(raw.get("algorithm"), f"limits[{index}].algorithm", default="fixed_window")
        if algorithm not in _ALGORITHMS:
            raise InputError(f"unsupported algorithm {algorithm!r}")
        sync_mode = _text(raw.get("sync_mode"), f"limits[{index}].sync_mode", default="strong")
        if sync_mode not in _SYNC_MODES:
            raise InputError(f"unsupported sync_mode {sync_mode!r}")
        key_fields = _str_tuple(raw.get("key_fields"), f"limits[{index}].key_fields") or ("client_ip",)
        unknown_fields = set(key_fields) - _KEY_FIELDS
        if unknown_fields:
            raise InputError(f"unsupported key field(s): {', '.join(sorted(unknown_fields))}")
        limits.append(
            Limit(
                route=route,
                algorithm=algorithm,
                threshold=_int(raw.get("threshold"), f"limits[{index}].threshold", default=10),
                window_seconds=_int(raw.get("window_seconds"), f"limits[{index}].window_seconds", default=60),
                key_fields=key_fields,
                nodes=_int(raw.get("nodes"), f"limits[{index}].nodes", default=1) or 1,
                sync_mode=sync_mode,
                check_then_increment=_bool(
                    raw.get("check_then_increment"), f"limits[{index}].check_then_increment"
                ),
                counter_ttl_seconds=_int(
                    raw.get("counter_ttl_seconds"), f"limits[{index}].counter_ttl_seconds"
                ),
            )
        )

    requests: list[Request] = []
    for index, item in enumerate(root.get("requests", [])):
        raw = _obj(item, f"requests[{index}]")
        headers_raw = _obj(raw.get("headers", {}), f"requests[{index}].headers")
        headers: dict[str, str | tuple[str, ...]] = {}
        for key, value in headers_raw.items():
            if isinstance(value, list):
                if not all(isinstance(entry, str) for entry in value):
                    raise InputError(f"requests[{index}].headers.{key} must be string or array of strings")
                headers[key] = tuple(value)
            elif isinstance(value, str):
                headers[key] = value
            else:
                raise InputError(f"requests[{index}].headers.{key} must be string or array of strings")
        requests.append(
            Request(
                request_id=_text(raw.get("id"), f"requests[{index}].id", default=f"req-{index + 1:03d}"),
                route=_text(raw.get("route"), f"requests[{index}].route"),
                timestamp=_number(raw.get("ts"), f"requests[{index}].ts"),
                peer=_text(raw.get("peer"), f"requests[{index}].peer", default="127.0.0.1"),
                headers=headers,
                account=_text(raw.get("account"), f"requests[{index}].account"),
                api_key=_text(raw.get("api_key"), f"requests[{index}].api_key"),
            )
        )

    responses: list[Response] = []
    for index, item in enumerate(root.get("responses", [])):
        raw = _obj(item, f"responses[{index}]")
        headers_raw = _obj(raw.get("headers", {}), f"responses[{index}].headers")
        if not all(isinstance(value, str) for value in headers_raw.values()):
            raise InputError(f"responses[{index}].headers values must be strings")
        responses.append(
            Response(
                status=_int(raw.get("status"), f"responses[{index}].status", default=200),
                headers=dict(headers_raw),
                body=_text(raw.get("body"), f"responses[{index}].body"),
                latency_ms=_number(raw.get("latency_ms", 0), f"responses[{index}].latency_ms"),
            )
        )

    return Scenario(
        name=name,
        guard=guard,
        limits=tuple(limits),
        requests=tuple(requests),
        responses=tuple(responses),
    )


def load_scenario(path: Path) -> Scenario:
    """Read and validate a scenario file from disk."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc
    return parse_scenario_document(document)


def is_sensitive_route(route: str) -> bool:
    """Return whether a route belongs to an authentication-sensitive surface."""
    lowered = route.lower()
    return any(token in lowered for token in _SENSITIVE_ROUTES)
