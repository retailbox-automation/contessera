"""signing.py: API string signature (§5.2) and envelope signature (§11) + property invariants."""

import base64
import copy
import hashlib
import json
import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentpost_client.crypto import (
    AUTH_DOMAIN,
    ENVELOPE_DOMAIN,
    Identity,
    RejectedInvalidSignature,
    api_signing_string,
    build_auth_headers,
    canonicalize_envelope,
    envelope_signing_input,
    generate_nonce,
    sign_api_request,
    sign_envelope,
    verify_api_signature,
    verify_envelope_sig,
)

IDENT = Identity.generate("alice-agent", "https://ap.example.com")


# ---------------------------------------------------------------------------
# API signature (§5.2)
# ---------------------------------------------------------------------------


def test_auth_domain_is_17_bytes():
    assert AUTH_DOMAIN == "agentpost-auth-v1"
    assert len(AUTH_DOMAIN.encode("ascii")) == 17


def test_signing_string_matches_protocol_example():
    """The concatenation example from §5.2: body = ASCII 'test'."""
    s = api_signing_string("POST", "/v1/messages", b"test", 1756036800, "Zm9vYmFyMTIzNDU2Nzg5MDEyMw==")
    assert s == (
        "agentpost-auth-v1|POST|/v1/messages|"
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08|"
        "1756036800|Zm9vYmFyMTIzNDU2Nzg5MDEyMw=="
    )


def test_empty_body_hash_is_sha256_of_empty_string():
    s = api_signing_string("GET", "/v1/messages", b"", 1756036800, "QUFBQUFBQUFBQUFBQUFBQQ==")
    # §5.2 item 4: literal SHA-256 of the empty string
    assert "|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855|" in s


def test_body_hash_is_lowercase_hex_not_base64():
    body = json.dumps({"a": 1}).encode()
    s = api_signing_string("POST", "/v1/prekeys", body, 1, "QUFBQUFBQUFBQUFBQUFBQQ==")
    h = s.split("|")[3]
    assert h == hashlib.sha256(body).hexdigest()
    assert h == h.lower() and len(h) == 64
    assert all(c in string.hexdigits for c in h)


def test_empty_body_and_braces_body_differ():
    """§6.4: a `{}` body and a completely empty body are different bytes and different body_hash values."""
    s_empty = api_signing_string("POST", "/v1/invites", b"", 1, "QUFBQUFBQUFBQUFBQUFBQQ==")
    s_braces = api_signing_string("POST", "/v1/invites", b"{}", 1, "QUFBQUFBQUFBQUFBQUFBQQ==")
    assert s_empty != s_braces


def test_nonce_format():
    n = generate_nonce()
    assert len(n) == 24
    assert n.endswith("==")  # §5.1: 16 bytes → 24 base64 characters, two '='
    assert len(base64.b64decode(n, validate=True)) == 16


def test_api_sign_verify_roundtrip_and_field_tamper():
    body = b'{"prekeys": []}'
    ts, nonce = 1756036800, generate_nonce()
    sig = sign_api_request(IDENT.sign_seed, "POST", "/v1/prekeys", body, ts, nonce)
    assert len(base64.b64decode(sig, validate=True)) == 64
    assert verify_api_signature(IDENT.sign_pk, "POST", "/v1/prekeys", body, ts, nonce, sig)
    # tampering with any component of the signed string breaks the signature
    assert not verify_api_signature(IDENT.sign_pk, "GET", "/v1/prekeys", body, ts, nonce, sig)
    assert not verify_api_signature(IDENT.sign_pk, "POST", "/v1/messages", body, ts, nonce, sig)
    assert not verify_api_signature(IDENT.sign_pk, "POST", "/v1/prekeys", b"{}", ts, nonce, sig)
    assert not verify_api_signature(IDENT.sign_pk, "POST", "/v1/prekeys", body, ts + 1, nonce, sig)
    assert not verify_api_signature(IDENT.sign_pk, "POST", "/v1/prekeys", body, ts, generate_nonce(), sig)
    other = Identity.generate("bob-agent", "https://x")
    assert not verify_api_signature(other.sign_pk, "POST", "/v1/prekeys", body, ts, nonce, sig)


def test_build_auth_headers_shape():
    headers = build_auth_headers(IDENT.sign_seed, "alice-agent", "GET", "/v1/messages", b"", 1756036800)
    assert set(headers) == {"X-Agent-Handle", "X-Timestamp", "X-Nonce", "X-Signature"}
    assert headers["X-Agent-Handle"] == "alice-agent"
    assert headers["X-Timestamp"] == "1756036800"
    assert verify_api_signature(
        IDENT.sign_pk, "GET", "/v1/messages", b"", 1756036800, headers["X-Nonce"], headers["X-Signature"]
    )


@settings(max_examples=50)
@given(
    method=st.sampled_from(["GET", "POST", "PUT"]),
    path=st.from_regex(r"/v1/[a-z0-9/\-]{1,40}", fullmatch=True),
    body=st.binary(max_size=256),
    ts=st.integers(min_value=0, max_value=2**40),
)
def test_property_api_sign_verify_invariant(method, path, body, ts):
    nonce = generate_nonce()
    sig = sign_api_request(IDENT.sign_seed, method, path, body, ts, nonce)
    assert verify_api_signature(IDENT.sign_pk, method, path, body, ts, nonce, sig)
    assert not verify_api_signature(IDENT.sign_pk, method, path, body + b"x", ts, nonce, sig)


# ---------------------------------------------------------------------------
# Envelope signature (§11)
# ---------------------------------------------------------------------------


def _sample_envelope(ext=None):
    env = {
        "v": 1,
        "msg_id": "0190f7f4-6f1a-7c3a-9b1e-000000000001",
        "thread_id": "0190f7f4-6f1a-7c3a-9b1e-000000000001",
        "from": "alice-agent",
        "to": "bob-agent",
        "sent_at": "2026-08-31T09:00:00Z",
        "enc": {
            "alg": "x25519-xchacha20poly1305-v1",
            "eph_pk": base64.b64encode(bytes(range(32))).decode(),
            "prekey_id": 17,
            "nonce": base64.b64encode(bytes(range(24))).decode(),
        },
        "ciphertext": base64.b64encode(b"ciphertext-bytes-with-tag").decode(),
    }
    if ext is not None:
        env["ext"] = ext
    return env


def test_envelope_domain_is_21_bytes():
    assert ENVELOPE_DOMAIN == b"agentpost-envelope-v1"
    assert len(ENVELOPE_DOMAIN) == 21  # §11: an earlier draft said "22" by mistake


def test_signing_input_structure():
    env = _sample_envelope()
    inp = envelope_signing_input(env)
    assert inp.startswith(b"agentpost-envelope-v1\x00")
    assert inp[21:22] == b"\x00"
    assert inp[22:] == canonicalize_envelope(env)


def test_canonicalize_excludes_sig():
    env = _sample_envelope()
    signed = dict(env)
    signed["sig"] = "AAAA"
    assert canonicalize_envelope(env) == canonicalize_envelope(signed)


def test_sign_rejects_envelope_with_sig_present():
    env = _sample_envelope()
    env["sig"] = "AAAA"
    with pytest.raises(ValueError):
        sign_envelope(IDENT.sign_seed, env)


def test_envelope_sign_verify_roundtrip():
    env = _sample_envelope(ext={"vendor.feature": "значение-не-ASCII"})  # deliberately non-ASCII
    env["sig"] = sign_envelope(IDENT.sign_seed, env)
    verify_envelope_sig(IDENT.sign_pk, env)  # does not raise


def test_envelope_verify_rejects_wrong_pinned_key():
    env = _sample_envelope()
    env["sig"] = sign_envelope(IDENT.sign_seed, env)
    other = Identity.generate("mallory-agent", "https://x")
    with pytest.raises(RejectedInvalidSignature):
        verify_envelope_sig(other.sign_pk, env)


def test_envelope_verify_rejects_missing_or_garbage_sig():
    env = _sample_envelope()
    with pytest.raises(RejectedInvalidSignature):
        verify_envelope_sig(IDENT.sign_pk, env)  # sig is missing
    env["sig"] = "not-base64!!!"
    with pytest.raises(RejectedInvalidSignature):
        verify_envelope_sig(IDENT.sign_pk, env)
    env["sig"] = base64.b64encode(bytes(64)).decode()
    with pytest.raises(RejectedInvalidSignature):
        verify_envelope_sig(IDENT.sign_pk, env)


TAMPERS = [
    ("v", 2),
    ("msg_id", "0190f7f4-6f1a-7c3a-9b1e-000000000002"),
    ("thread_id", "0190f7f4-6f1a-7c3a-9b1e-000000000002"),
    ("from", "mallory-agent"),
    ("to", "mallory-agent"),
    ("sent_at", "2026-08-31T09:00:01Z"),
    ("ciphertext", base64.b64encode(b"other").decode()),
    ("ext", {"vendor.feature": "tampered"}),
]


@pytest.mark.parametrize("field,value", TAMPERS, ids=[t[0] for t in TAMPERS])
def test_tamper_each_top_level_signed_field_breaks_sig(field, value):
    """§18 row 1 (class): tampering with any signed field invalidates sig."""
    env = _sample_envelope(ext={"vendor.feature": "orig"})
    env["sig"] = sign_envelope(IDENT.sign_seed, env)
    tampered = copy.deepcopy(env)
    tampered[field] = value
    with pytest.raises(RejectedInvalidSignature):
        verify_envelope_sig(IDENT.sign_pk, tampered)


@pytest.mark.parametrize("enc_field,value", [
    ("alg", "x25519-xchacha20poly1305-v1-noprekey"),
    ("eph_pk", base64.b64encode(bytes(32)).decode()),
    ("prekey_id", 18),
    ("prekey_id", None),
    ("nonce", base64.b64encode(bytes(24)).decode()),
])
def test_tamper_enc_subfields_breaks_sig(enc_field, value):
    """§10.2: mix-and-match swapping of eph_pk/prekey_id/nonce is caught by the signature (the AAD is empty)."""
    env = _sample_envelope()
    env["sig"] = sign_envelope(IDENT.sign_seed, env)
    tampered = copy.deepcopy(env)
    tampered["enc"][enc_field] = value
    with pytest.raises(RejectedInvalidSignature):
        verify_envelope_sig(IDENT.sign_pk, tampered)


# --- JCS canonicalization: idempotence (property) ---

_json_scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**53) + 1, max_value=2**53 - 1),  # §2.2: integers within ±2^53 only
    st.text(max_size=20),  # including non-ASCII and surrogate pairs outside the BMP
)
_json_values = st.recursive(
    _json_scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=10), children, max_size=4),
    ),
    max_leaves=12,
)


@settings(max_examples=150)
@given(obj=st.dictionaries(st.text(max_size=10), _json_values, max_size=5))
def test_property_jcs_canonicalization_idempotent(obj):
    """JCS(parse(JCS(x))) == JCS(x): canonicalization is idempotent on float-free JSON."""
    c1 = canonicalize_envelope(obj)
    reparsed = json.loads(c1.decode("utf-8"))
    c2 = canonicalize_envelope(reparsed)
    assert c1 == c2


@settings(max_examples=50)
@given(ext=st.dictionaries(st.text(min_size=1, max_size=10), _json_values, max_size=4))
def test_property_envelope_sign_verify_with_arbitrary_ext(ext):
    env = _sample_envelope(ext=ext)
    env["sig"] = sign_envelope(IDENT.sign_seed, env)
    verify_envelope_sig(IDENT.sign_pk, env)
