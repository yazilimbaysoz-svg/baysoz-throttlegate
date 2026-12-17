"""Canonical identity resolution and parser-differential detection.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import hashlib
import ipaddress
import unicodedata
from dataclasses import dataclass

from .models import Guard, Request


@dataclass(frozen=True, slots=True)
class Identity:
    client_ip: str
    account: str
    api_key: str
    spoofed_forwarded: bool
    ambiguous_forwarded: bool
    mapped_ip: bool
    zoned_ip: bool
    oversized_field: bool


def _header_values(request: Request, names: tuple[str, ...]) -> list[str]:
    values: list[str] = []
    lowered = {key.lower(): value for key, value in request.headers.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is None:
            continue
        if isinstance(value, tuple):
            values.extend(value)
        else:
            values.append(value)
    return values


def _peer_ip(peer: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(peer.split("%", 1)[0])
    except ValueError:
        return None


def _is_trusted(peer: str, networks: tuple[str, ...]) -> bool:
    address = _peer_ip(peer)
    if address is None:
        return False
    for cidr in networks:
        try:
            if address in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _canonical_ip(raw: str) -> tuple[str, bool, bool]:
    text = raw.strip()
    zoned = "%" in text
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    text = text.split("%", 1)[0]
    mapped = False
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text.lower(), mapped, zoned
    mapped = isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None
    if mapped and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped), True, zoned
    return str(address), mapped, zoned


def _normalize_account(raw: str, mode: str) -> str:
    if mode == "raw":
        return raw
    value = unicodedata.normalize("NFC", raw)
    if mode == "nfc_casefold":
        return value.casefold()
    local, separator, domain = value.casefold().partition("@")
    local = local.split("+", 1)[0].replace(".", "")
    if separator:
        return f"{local}@{domain}"
    return local


def _hash_credential(raw: str) -> str:
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return digest[:24]


def resolve_identity(request: Request, guard: Guard) -> Identity:
    """Resolve one request against the declared guard parser profile."""
    peer = request.peer
    trusted = _is_trusted(peer, guard.trusted_proxies)
    forwarded = _header_values(request, guard.client_ip_headers)
    ambiguous = len(forwarded) > 1
    spoofed = bool(forwarded) and not trusted and guard.honor_untrusted_forwarded

    peer_canonical, peer_mapped, peer_zoned = _canonical_ip(peer)
    client_ip = peer_canonical
    mapped, zoned = peer_mapped, peer_zoned
    if forwarded and (trusted or guard.honor_untrusted_forwarded):
        entries = [entry.strip().split(";", 1)[0].strip() for entry in forwarded]
        entries = [entry for entry in entries if entry]
        if entries:
            if guard.forwarded_policy in {"rightmost_untrusted", "last"}:
                chosen = entries[-1]
            elif guard.forwarded_policy in {"leftmost", "first"}:
                chosen = entries[0]
            else:
                chosen = peer
            client_ip, mapped, zoned = _canonical_ip(chosen)

    if guard.ip_normalization == "raw" and forwarded:
        raw_choice = forwarded[0] if guard.forwarded_policy in {"leftmost", "first"} else forwarded[-1]
        client_ip = raw_choice.strip()

    account = _normalize_account(request.account, guard.account_normalization)
    oversized = (
        len(request.account) > 254
        or len(request.api_key) > 512
        or any(len(value) > 512 for value in forwarded)
    )
    return Identity(
        client_ip=client_ip,
        account=account,
        api_key=_hash_credential(request.api_key),
        spoofed_forwarded=spoofed,
        ambiguous_forwarded=ambiguous,
        mapped_ip=mapped,
        zoned_ip=zoned,
        oversized_field=oversized,
    )


def canonical_account(raw: str) -> str:
    """Return the strongest normalization of an account for witness comparison."""
    return _normalize_account(raw, "alias")


def canonical_ip(raw: str) -> str:
    """Return the canonical textual form of a client IP."""
    return _canonical_ip(raw)[0]
