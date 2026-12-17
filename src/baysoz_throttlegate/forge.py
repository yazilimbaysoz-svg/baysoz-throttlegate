"""Bounded adversarial request corpus generation (offline).

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import asdict

from .attribution import ATTRIBUTION
from .identity import canonical_account


def forge_corpus(seed_account: str, seed_ip: str) -> list[dict[str, object]]:
    """Generate deterministic bypass probes for a declared identity seed."""
    alias = canonical_account(seed_account)
    local, separator, domain = alias.partition("@")
    variants = [seed_account, seed_account.upper(), f" {seed_account} ", alias]
    if separator:
        variants.extend([f"{local}+tag@{domain}", f"{local.replace('.', '')}@{domain}"])
    probes: list[dict[str, object]] = []
    for index, account in enumerate(dict.fromkeys(variants)):
        probes.append(
            {
                "probe_id": f"TG-ACCT-{index + 1:02d}",
                "technique": "account-normalization-differential",
                "account": account,
                "expected_identity": alias,
                "attribution": ATTRIBUTION,
            }
        )
    ip_variants = [
        seed_ip,
        f"::ffff:{seed_ip}",
        f"{seed_ip}:443",
        f"[{seed_ip}]",
    ]
    for index, value in enumerate(dict.fromkeys(ip_variants)):
        probes.append(
            {
                "probe_id": f"TG-IP-{index + 1:02d}",
                "technique": "forwarded-header-differential",
                "headers": {"X-Forwarded-For": value},
                "expected_identity": seed_ip,
                "attribution": ATTRIBUTION,
            }
        )
    probes.append(
        {
            "probe_id": "TG-RACE-01",
            "technique": "check-then-increment-race",
            "note": "Replay identical authorized requests concurrently across guard nodes.",
            "attribution": ATTRIBUTION,
        }
    )
    return probes


def corpus_as_dict(seed_account: str, seed_ip: str) -> dict[str, object]:
    """Return the corpus in a JSON-serializable envelope."""
    return {
        "attribution": ATTRIBUTION,
        "seed_account": seed_account,
        "seed_ip": seed_ip,
        "probe_count": len(forge_corpus(seed_account, seed_ip)),
        "probes": forge_corpus(seed_account, seed_ip),
    }


def as_json_ready(value: object) -> object:
    """Convert a dataclass-based object into plain JSON data."""
    return asdict(value) if hasattr(value, "__dataclass_fields__") else value
