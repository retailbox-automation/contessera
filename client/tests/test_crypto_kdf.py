"""kdf.py: HKDF-SHA256 on the official RFC 5869 Appendix A vectors (all three SHA-256
cases A.1–A.3) plus the derive_message_key rules of §9.1 item 7."""

import pytest

from agentpost_client.crypto import HKDF_SALT, derive_message_key, hkdf_sha256

MSG_ID = "0190f7f4-6f1a-7c3a-9b1e-000000000001"


# --- RFC 5869 Appendix A (SHA-256) ---

RFC5869_VECTORS = [
    # A.1 Basic test case with SHA-256
    dict(
        ikm=bytes.fromhex("0b" * 22),
        salt=bytes.fromhex("000102030405060708090a0b0c"),
        info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        length=42,
        okm=bytes.fromhex(
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        ),
    ),
    # A.2 Test with SHA-256 and longer inputs/outputs
    dict(
        ikm=bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f"
            "303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f"
        ),
        salt=bytes.fromhex(
            "606162636465666768696a6b6c6d6e6f"
            "707172737475767778797a7b7c7d7e7f"
            "808182838485868788898a8b8c8d8e8f"
            "909192939495969798999a9b9c9d9e9f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        ),
        info=bytes.fromhex(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
            "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        ),
        length=82,
        okm=bytes.fromhex(
            "b11e398dc80327a1c8e7f78c596a4934"
            "4f012eda2d4efad8a050cc4c19afa97c"
            "59045a99cac7827271cb41c65e590e09"
            "da3275600c2f09b8367793a9aca3db71"
            "cc30c58179ec3e87c14c01d5c1f3434f"
            "1d87"
        ),
    ),
    # A.3 Test with SHA-256 and zero-length salt/info
    dict(
        ikm=bytes.fromhex("0b" * 22),
        salt=b"",
        info=b"",
        length=42,
        okm=bytes.fromhex(
            "8da4e775a563c18f715f802a063c5a31"
            "b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8"
        ),
    ),
]


@pytest.mark.parametrize("vec", RFC5869_VECTORS, ids=["A.1", "A.2", "A.3"])
def test_hkdf_rfc5869_appendix_a(vec):
    assert hkdf_sha256(vec["ikm"], vec["salt"], vec["info"], vec["length"]) == vec["okm"]


# --- derive_message_key (§9.1 item 7) ---


def test_salt_is_exactly_12_bytes_agentpost_v1():
    assert HKDF_SALT == b"agentpost-v1"
    assert len(HKDF_SALT) == 12


def test_derive_message_key_matches_manual_hkdf():
    ikm = bytes(range(64))
    key = derive_message_key(ikm, MSG_ID)
    assert len(key) == 32
    assert key == hkdf_sha256(ikm, b"agentpost-v1", MSG_ID.encode("ascii"), 32)


def test_derive_message_key_noprekey_ikm_32():
    ikm = bytes(range(32))
    key = derive_message_key(ikm, MSG_ID)
    assert len(key) == 32
    # a different IKM (same prefix, but 64 bytes) gives a different key
    assert key != derive_message_key(bytes(range(32)) + bytes(32), MSG_ID)


def test_derive_message_key_msg_id_case_and_form_enforced():
    ikm = bytes(64)
    # §9.1 item 7: an upper-case msg_id or one without hyphens is a different byte string, NOT ALLOWED
    with pytest.raises(ValueError):
        derive_message_key(ikm, MSG_ID.upper())
    with pytest.raises(ValueError):
        derive_message_key(ikm, MSG_ID.replace("-", ""))
    with pytest.raises(ValueError):
        derive_message_key(ikm, "not-a-uuid")
    # a non-UUIDv7 (version nibble 4) is rejected too
    with pytest.raises(ValueError):
        derive_message_key(ikm, "0190f7f4-6f1a-4c3a-9b1e-000000000001")


def test_derive_message_key_rejects_wrong_ikm_length():
    with pytest.raises(ValueError):
        derive_message_key(bytes(16), MSG_ID)


def test_derive_message_key_different_msg_id_different_key():
    ikm = bytes(64)
    other = "0190f7f4-6f1a-7c3a-9b1e-000000000002"
    assert derive_message_key(ikm, MSG_ID) != derive_message_key(ikm, other)
