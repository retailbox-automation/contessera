"""Sealing the local copy of a message (crypto/local_copy.py, protocol §8.5, §17.2; 0.1.7)."""

from __future__ import annotations

import base64

import pytest

from agentpost_client.crypto import (
    HKDF_SALT,
    Identity,
    StorageError,
    derive_copy_key,
    derive_message_key,
    hkdf_sha256,
    is_sealed,
    open_copy,
    seal_copy,
)
from agentpost_client.crypto.local_copy import (
    COPY_KEY_INFO,
    COPY_KID_INFO,
    SEALED_PREFIX,
    sealed_copy_bytes,
)

MID = "0192a000-0000-7000-8000-000000000001"
OTHER_MID = "0192a000-0000-7000-8000-000000000002"


def _ident() -> Identity:
    return Identity.generate("our-agent", "https://agentpost.test")


def test_the_key_is_derived_from_identity_dh_sk_with_its_own_info():
    ident = _ident()
    k = derive_copy_key(ident.dh_sk)
    # the formula from the module docstring, computed independently: HKDF-SHA256 with its own info
    assert k.key == hkdf_sha256(ident.dh_sk, HKDF_SALT, COPY_KEY_INFO, 32)
    assert k.kid == hkdf_sha256(ident.dh_sk, HKDF_SALT, COPY_KID_INFO, 8).hex()
    assert derive_copy_key(ident.dh_sk) == k  # deterministic: both processes of one home get one key
    assert len(k.key) == 32 and len(k.kid) == 16 and k.kid != k.key[:8].hex()
    # differs from the message key derived from the same material (different purpose, different info)
    assert k.key != derive_message_key(ident.dh_sk, MID)
    # not the same as the one from the signing key, and different for different identities
    assert derive_copy_key(ident.sign_seed) != k
    other = derive_copy_key(_ident().dh_sk)
    assert other.key != k.key and other.kid != k.kid
    assert k.key.hex() not in repr(k) and k.kid in repr(k)  # the key does not end up in a traceback
    with pytest.raises(ValueError):
        derive_copy_key(b"short")


def test_seal_and_open_round_trip_with_fresh_nonces():
    k = derive_copy_key(_ident().dh_sk)
    plain = '{"data":{"text":"hello"},"msg_id":"x"}'.encode("utf-8")
    a, b = seal_copy(plain, MID, k), seal_copy(plain, MID, k)
    assert a["enc"]["nonce"] != b["enc"]["nonce"] and a["ciphertext"] != b["ciphertext"]
    assert open_copy(a, MID, k) == plain == open_copy(b, MID, k)
    assert is_sealed(a) and not is_sealed({"schema_version": 1, "data": None})
    raw = sealed_copy_bytes(a)
    assert raw.startswith(SEALED_PREFIX) and raw.isascii()
    assert "hello".encode("utf-8") not in raw and b'"text"' not in raw and b'"data"' not in raw
    assert set(a) == {"format", "schema_version", "msg_id", "enc", "ciphertext"}


def test_every_way_to_get_it_wrong_is_a_storage_error_with_a_reason():
    k = derive_copy_key(_ident().dh_sk)
    sealed = seal_copy(b'{"k":1}', MID, k)

    with pytest.raises(StorageError, match="another key"):
        open_copy(sealed, MID, derive_copy_key(_ident().dh_sk))
    with pytest.raises(StorageError, match="another message"):
        open_copy(sealed, OTHER_MID, k)
    # renaming and forging the plaintext msg_id is not enough: the AAD binds the ciphertext to msg_id
    moved = {**sealed, "msg_id": OTHER_MID}
    with pytest.raises(StorageError, match="changed or damaged"):
        open_copy(moved, OTHER_MID, k)
    flipped = bytearray(base64.b64decode(sealed["ciphertext"]))
    flipped[0] ^= 1
    with pytest.raises(StorageError, match="changed or damaged"):
        open_copy({**sealed, "ciphertext": base64.b64encode(bytes(flipped)).decode()}, MID, k)
    with pytest.raises(StorageError, match="newer agentpost-client"):
        open_copy({**sealed, "schema_version": 3}, MID, k)
    with pytest.raises(StorageError, match="damaged"):
        open_copy({**sealed, "schema_version": "2"}, MID, k)
    with pytest.raises(StorageError, match="damaged"):
        open_copy({**sealed, "ciphertext": "***"}, MID, k)
    with pytest.raises(StorageError, match="truncated"):
        open_copy({**sealed, "ciphertext": base64.b64encode(b"short").decode()}, MID, k)
    with pytest.raises(StorageError, match="algorithm"):
        open_copy({**sealed, "enc": {**sealed["enc"], "alg": "aes-gcm"}}, MID, k)
    with pytest.raises(ValueError):
        seal_copy(b"{}", "../identity", k)
