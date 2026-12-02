"""The protocol's two signatures with one Ed25519 identity key, with domain separation:

- API request signature (§5.2): domain "agentpost-auth-v1" (17 bytes);
- envelope signature (§11): domain "agentpost-envelope-v1" (21 bytes), JCS (RFC 8785).
"""

from __future__ import annotations

import base64
import hashlib

import nacl.exceptions
import nacl.signing
import nacl.utils
import rfc8785

from .errors import RejectedInvalidSignature, RejectedMalformedEnvelope

AUTH_DOMAIN = "agentpost-auth-v1"
assert len(AUTH_DOMAIN.encode("ascii")) == 17  # §5.2

ENVELOPE_DOMAIN = b"agentpost-envelope-v1"
assert len(ENVELOPE_DOMAIN) == 21  # §11

# §5.2 item 4: SHA-256 of an empty body
EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


# ---------------------------------------------------------------------------
# API request signature (§5.2)
# ---------------------------------------------------------------------------


def generate_nonce() -> str:
    """§5.1: standard base64 of 16 random bytes -> 24 characters, ends with '=='."""
    return _b64e(nacl.utils.random(16))


def api_signing_string(method: str, path: str, body: bytes, timestamp: int, nonce: str) -> str:
    """domain|method|path|body_hash|timestamp|nonce: byte-exact concatenation with 0x7C."""
    body_hash = hashlib.sha256(body).hexdigest()  # lowercase hex; empty body -> EMPTY_BODY_SHA256
    return "|".join([AUTH_DOMAIN, method.upper(), path, body_hash, str(int(timestamp)), nonce])


def sign_api_request(sign_seed: bytes, method: str, path: str, body: bytes,
                     timestamp: int, nonce: str) -> str:
    s = api_signing_string(method, path, body, timestamp, nonce)
    sig = nacl.signing.SigningKey(sign_seed).sign(s.encode("utf-8")).signature
    return _b64e(sig)


def verify_api_signature(sign_pk: bytes, method: str, path: str, body: bytes,
                         timestamp: int, nonce: str, signature_b64: str) -> bool:
    s = api_signing_string(method, path, body, timestamp, nonce)
    try:
        nacl.signing.VerifyKey(sign_pk).verify(
            s.encode("utf-8"), base64.b64decode(signature_b64, validate=True)
        )
        return True
    except (nacl.exceptions.BadSignatureError, ValueError):
        return False


def build_auth_headers(sign_seed: bytes, handle: str, method: str, path: str, body: bytes,
                       timestamp: int, nonce: str | None = None) -> dict[str, str]:
    """The four §5.1 headers."""
    nonce = nonce if nonce is not None else generate_nonce()
    return {
        "X-Agent-Handle": handle,
        "X-Timestamp": str(int(timestamp)),
        "X-Nonce": nonce,
        "X-Signature": sign_api_request(sign_seed, method, path, body, timestamp, nonce),
    }


# ---------------------------------------------------------------------------
# Envelope signature (§11)
# ---------------------------------------------------------------------------


def canonicalize_envelope(envelope: dict) -> bytes:
    """JCS (RFC 8785, the rfc8785 package) of the envelope object WITHOUT the `sig` key (§11)."""
    unsigned = {k: v for k, v in envelope.items() if k != "sig"}
    try:
        return rfc8785.dumps(unsigned)
    except Exception as exc:
        raise RejectedMalformedEnvelope(f"JCS canonicalization failed: {exc}") from exc


def envelope_signing_input(envelope: dict) -> bytes:
    """signing_input = DOMAIN || 0x00 || C (§11)."""
    return ENVELOPE_DOMAIN + b"\x00" + canonicalize_envelope(envelope)


def sign_envelope(sign_seed: bytes, envelope_without_sig: dict) -> str:
    if "sig" in envelope_without_sig:
        # §11: when the signature is computed, the `sig` key is physically absent
        raise ValueError("envelope must not contain 'sig' when signing")
    sig = nacl.signing.SigningKey(sign_seed).sign(envelope_signing_input(envelope_without_sig)).signature
    return _b64e(sig)


def verify_envelope_sig(pinned_sign_pk: bytes, envelope: dict) -> None:
    """§11/§14.4: checked against the sender's PINNED key; failure -> REJECTED_INVALID_SIGNATURE."""
    sig_b64 = envelope.get("sig")
    if not isinstance(sig_b64, str):
        raise RejectedInvalidSignature("missing or non-string 'sig'")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except ValueError as exc:
        raise RejectedInvalidSignature(f"sig is not valid base64: {exc}") from exc
    try:
        nacl.signing.VerifyKey(pinned_sign_pk).verify(envelope_signing_input(envelope), sig)
    except nacl.exceptions.BadSignatureError as exc:
        raise RejectedInvalidSignature(str(exc)) from exc
