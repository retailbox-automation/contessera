"""Safety number (protocol §13): the input covers BOTH keys of each side."""

from __future__ import annotations

import hashlib


def safety_input(ed25519_pk_a: bytes, x25519_pk_a: bytes,
                 ed25519_pk_b: bytes, x25519_pk_b: bytes) -> bytes:
    """128 bytes: two 64-byte blocks (signing key first), sorted by memcmp (§13 items 1-3)."""
    for pk in (ed25519_pk_a, x25519_pk_a, ed25519_pk_b, x25519_pk_b):
        if len(pk) != 32:
            raise ValueError("each public key must be 32 raw bytes")
    block_a = ed25519_pk_a + x25519_pk_a
    block_b = ed25519_pk_b + x25519_pk_b
    lo, hi = sorted((block_a, block_b))
    return lo + hi


def digest_to_safety_digits(digest: bytes) -> str:
    """§13 items 5-8: big-endian int -> decimal string zfill(78) -> first 30 digits -> 6 groups of 5."""
    n = int.from_bytes(digest, "big")
    decimal = str(n).zfill(78)
    digits = decimal[:30]
    return " ".join(digits[i:i + 5] for i in range(0, 30, 5))


def safety_number(ed25519_pk_a: bytes, x25519_pk_a: bytes,
                  ed25519_pk_b: bytes, x25519_pk_b: bytes) -> str:
    digest = hashlib.sha256(
        safety_input(ed25519_pk_a, x25519_pk_a, ed25519_pk_b, x25519_pk_b)
    ).digest()
    return digest_to_safety_digits(digest)
