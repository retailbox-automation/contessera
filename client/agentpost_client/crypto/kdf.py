"""HKDF-SHA256 (protocol §9.1 item 7).

The only allowed source of the primitive is cryptography.hazmat (§9: PyNaCl does not
export HKDF; assembling it by hand from HMAC is NOT ALLOWED).
"""

from __future__ import annotations

import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# §9.1: SALT = the UTF-8 bytes of the ASCII literal "agentpost-v1" (exactly 12 bytes)
HKDF_SALT = b"agentpost-v1"
assert len(HKDF_SALT) == 12

# §6.6/§9.1 item 7: canonical lowercase UUIDv7; another case or form gives another INFO and another key
MSG_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """Two-step RFC 5869 (Extract -> Expand)."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def derive_message_key(ikm: bytes, msg_id: str) -> bytes:
    """key = HKDF-SHA256(IKM; salt="agentpost-v1"; info=msg_id (36 ASCII bytes); L=32)."""
    if not MSG_ID_RE.fullmatch(msg_id):
        raise ValueError(f"msg_id is not canonical lowercase UUIDv7: {msg_id!r}")
    info = msg_id.encode("ascii")
    assert len(info) == 36
    if len(ikm) not in (32, 64):  # §9.1 item 6 (64) / §9.2 item 2 (32)
        raise ValueError(f"IKM must be 32 (noprekey) or 64 (normal) bytes, got {len(ikm)}")
    return hkdf_sha256(ikm, HKDF_SALT, info, 32)
