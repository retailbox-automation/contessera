"""Crypto layer of the Agent Post client (protocol §5, §8-§13)."""

from .envelope import (
    ALG,
    ALG_NOPREKEY,
    CONTENT_TYPE_RE,
    KNOWN_ALGS,
    SCHEMA_TAG_RE,
    aead_decrypt,
    aead_encrypt,
    build_plaintext,
    generate_msg_id,
    open_envelope,
    seal_envelope,
)
from .errors import (
    AbortDegenerateDH,
    AbortPrekeySignature,
    ProtocolError,
    RejectedDecryptionFailed,
    RejectedDegenerateDH,
    RejectedInvalidSignature,
    RejectedMalformedEnvelope,
    RejectedMalformedPlaintext,
    RejectedPrekeyNotFound,
    RejectedUnknownAlg,
    StorageError,
)
from .kdf import HKDF_SALT, derive_message_key, hkdf_sha256
from .local_copy import CopyKey, derive_copy_key, is_sealed, open_copy, seal_copy
from .keys import (
    Identity,
    Prekey,
    PrekeyStore,
    generate_x25519_keypair,
    prekey_signing_input,
    sign_prekey,
    verify_prekey_sig,
)
from .safety import safety_number
from .signing import (
    AUTH_DOMAIN,
    ENVELOPE_DOMAIN,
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
from .x3dh import generate_ephemeral, receiver_derive, sender_derive

__all__ = [
    "ALG", "ALG_NOPREKEY", "KNOWN_ALGS", "HKDF_SALT", "AUTH_DOMAIN", "ENVELOPE_DOMAIN",
    "SCHEMA_TAG_RE", "CONTENT_TYPE_RE",
    "Identity", "Prekey", "PrekeyStore",
    "aead_decrypt", "aead_encrypt", "build_plaintext", "generate_msg_id",
    "open_envelope", "seal_envelope",
    "derive_message_key", "hkdf_sha256",
    "CopyKey", "derive_copy_key", "is_sealed", "open_copy", "seal_copy",
    "generate_x25519_keypair", "prekey_signing_input", "sign_prekey", "verify_prekey_sig",
    "safety_number",
    "api_signing_string", "build_auth_headers", "canonicalize_envelope",
    "envelope_signing_input", "generate_nonce", "sign_api_request",
    "sign_envelope", "verify_api_signature", "verify_envelope_sig",
    "generate_ephemeral", "receiver_derive", "sender_derive",
    "ProtocolError", "AbortDegenerateDH", "AbortPrekeySignature",
    "RejectedDecryptionFailed", "RejectedDegenerateDH", "RejectedInvalidSignature",
    "RejectedMalformedEnvelope", "RejectedMalformedPlaintext", "RejectedPrekeyNotFound",
    "RejectedUnknownAlg", "StorageError",
]
