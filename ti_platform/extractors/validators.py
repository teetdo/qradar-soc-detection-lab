"""Find candidate IOCs in text and decide whether each one is valid.

Regular expressions only *find candidates*. Every candidate is then checked
by a validator, because log text is full of look-alikes: version numbers
(8.0), audit serials (1794194221.687), Java class names
(com.q1labs.core...), QRadar JSON-RPC names (QRadar.auditMenuItemSelected).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterator, Optional, Tuple

# ---------------------------------------------------------------- IPv4
# Four groups of 1-3 digits, not glued to other digits or dots.
IPV4_CANDIDATE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)")


def ipv4_scope(value: str) -> Optional[str]:
    """Return the scope of a valid IPv4 address, or None if invalid.

    Python's ``ipaddress`` module rejects 999.1.1.1 and leading zeros
    (010.0.0.1), so we do not have to write that logic ourselves.
    """
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    if ip.is_unspecified:          # 0.0.0.0 = "no address", not an IOC
        return None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    return "public"


def find_ipv4(text: str) -> Iterator[Tuple[str, str]]:
    """Yield (ip, scope) for every valid IPv4 address in ``text``."""
    for match in IPV4_CANDIDATE.finditer(text):
        scope = ipv4_scope(match.group(1))
        if scope:
            yield match.group(1), scope


# ---------------------------------------------------------------- hashes
# Hex runs of exactly 32/40/64 characters, not part of a longer hex/word run
# and not part of a UUID (hyphen-joined).
HASH_CANDIDATE = re.compile(r"(?<![0-9A-Za-z-])([0-9a-fA-F]{32,64})(?![0-9A-Za-z-])")
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


def find_hashes(text: str) -> Iterator[Tuple[str, str]]:
    """Yield (hash_type, lowercase_hash) for MD5/SHA1/SHA256 strings."""
    for match in HASH_CANDIDATE.finditer(text):
        value = match.group(1)
        hash_type = HASH_TYPES.get(len(value))
        if not hash_type:
            continue
        if value.isdigit():  # long decimal numbers are IDs, not hashes
            continue
        yield hash_type, value.lower()


# ---------------------------------------------------------------- domains
# A conservative allow-list of top-level domains. Without it, any
# "word.word" (e.g. QRadar.auditMenuItemSelected) would look like a domain.
# Extend this list if your data uses other TLDs (see docs, "limitations").
KNOWN_TLDS = frozenset(
    """
    com net org edu gov mil int info biz name pro mobi asia tel
    io co ai app dev cloud online site tech store xyz top club live shop
    icu cc tk ml ga cf gq ws su ru cn vn jp kr tw hk sg th my id ph in pk
    uk de fr nl be ch at it es pt pl cz se no fi dk ie eu us ca mx br ar
    au nz za ng ke eg tr ir ua by kz il sa ae
    """.split()
)
DOMAIN_CANDIDATE = re.compile(
    r"(?<![\w.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![\w-]|\.[A-Za-z0-9])"
)


def is_valid_domain(value: str) -> bool:
    """Check length rules (RFC 1035) and that the TLD is known."""
    if len(value) > 253:
        return False
    labels = value.split(".")
    if len(labels) < 2:
        return False
    if any(not label or len(label) > 63 for label in labels):
        return False
    if labels[-1] not in KNOWN_TLDS:
        return False
    if all(label.isdigit() for label in labels[:-1]):
        return False
    return True


def find_domains(text: str) -> Iterator[str]:
    """Yield lowercase domain names found in ``text``."""
    for match in DOMAIN_CANDIDATE.finditer(text):
        value = match.group(1).lower().rstrip(".")
        if is_valid_domain(value):
            yield value
