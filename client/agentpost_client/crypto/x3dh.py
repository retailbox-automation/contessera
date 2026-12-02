"""X3DH-lite (protocol §9): establishing a one-time session key.

X25519 only through nacl.bindings.crypto_scalarmult (§9: NOT nacl.public.Box).
"""

from __future__ import annotations

import nacl.bindings
import nacl.utils

from .errors import AbortDegenerateDH, RejectedDegenerateDH
from .kdf import derive_message_key

_ZERO32 = b"\x00" * 32


class _DegenerateDH(Exception):
    pass


def _x25519(sk: bytes, pk: bytes) -> bytes:
    # §9.1 item 5: on a low-order point PyNaCl raises (libsodium -1); plus an explicit
    # byte-wise comparison with 32 zero bytes (protection against a library behaviour change)
    try:
        out = nacl.bindings.crypto_scalarmult(sk, pk)
    except Exception as exc:  # PyNaCl raises RuntimeError/CryptoError
        raise _DegenerateDH(str(exc)) from exc
    if out == _ZERO32:
        raise _DegenerateDH("all-zero shared secret")
    return out


def generate_ephemeral() -> tuple[bytes, bytes]:
    """A fresh ephemeral pair for EVERY message sent (§9.1 item 2)."""
    sk = nacl.utils.random(32)
    return sk, nacl.bindings.crypto_scalarmult_base(sk)


def sender_derive(eph_sk: bytes, recipient_dh_pk: bytes, recipient_prekey_pk: bytes | None,
                  msg_id: str) -> bytes:
    """Sender-side key: §9.1 (a prekey exists) or §9.2 (prekey_pk=None, dh1 only)."""
    try:
        dh1 = _x25519(eph_sk, recipient_dh_pk)
        if recipient_prekey_pk is None:
            ikm = dh1  # §9.2 item 2: exactly 32 bytes, no concatenation
        else:
            dh2 = _x25519(eph_sk, recipient_prekey_pk)
            ikm = dh1 + dh2  # §9.1 item 6: dh1 always first
    except _DegenerateDH as exc:
        raise AbortDegenerateDH(str(exc)) from exc
    return derive_message_key(ikm, msg_id)


def receiver_derive(identity_dh_sk: bytes, prekey_sk: bytes | None, eph_pk: bytes,
                    msg_id: str) -> bytes:
    """The same key on the recipient side (§12 step 4: refusal REJECTED_DEGENERATE_DH)."""
    try:
        dh1 = _x25519(identity_dh_sk, eph_pk)
        if prekey_sk is None:
            ikm = dh1
        else:
            dh2 = _x25519(prekey_sk, eph_pk)
            ikm = dh1 + dh2
    except _DegenerateDH as exc:
        raise RejectedDegenerateDH(str(exc)) from exc
    return derive_message_key(ikm, msg_id)
