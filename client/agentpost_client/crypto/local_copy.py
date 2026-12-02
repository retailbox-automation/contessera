"""Encryption of the local copy of a received message (protocol §8.5, §12.1 item 3, §17.2).

Before ack the client puts EVERY received message in full into
`{home}/inbox/full/<msg_id>.json`. The file is a sealed copy: the body (data, note and all
record metadata) is encrypted; only the format, msg_id, cipher parameters and the key id are
in the clear, so `cat`, a disk search, an indexer, a directory backup or a model with a
shell cannot read the body around the §17.3 wrapper.

The key is derived from the recipient's identity encryption key (`identity_dh_sk`, §8.1):

    key = HKDF-SHA256(IKM = identity_dh_sk; salt = "agentpost-v1";
                      info = "agentpost-local-copy-key-v1"; L = 32)
    kid = hex(HKDF-SHA256(IKM = identity_dh_sk; salt = "agentpost-v1";
                          info = "agentpost-local-copy-kid-v1"; L = 8))

Why derived and not a separate key file next to it:
- no new secret on disk: nothing extra to store, lose or back up; the key exists exactly
  when the client can receive at all (no identity.json, no receiving);
- no creation race: two processes on one home (the MCP server and `ap inbox`, automatic
  polling and a manual command) get the same key. A separate key file would have to be
  created exclusively, and a lost race means copies under a key that is then overwritten,
  which is exactly the loss the copy exists to prevent;
- the same trust boundary: identity_dh_sk lives in identity.json next to the signing key, and
  whoever has that file already acts as the agent (signs §5/§11, decrypts §9.2 messages). A
  key file in the same home is no better protection against someone who reads the whole
  home;
- the copy travels with identity: a home moved as a whole reads its copies; an `inbox/`
  directory copied or backed up without identity.json cannot be read.
Cost: if this home's identity.json is replaced with a new one (deleted and registered again),
the old copies no longer open; the error says so directly (kid does not match).
The protocol uses identity_dh_sk only in the §9 derivation; HKDF with a separate `info` keeps
the purposes apart (message keys, §9.1 item 7, take IKM from DH outputs and `info` = msg_id).

Cipher: XChaCha20-Poly1305 IETF from PyNaCl (the same as the envelope, §10.2), a random
24-byte nonce for every record, AAD = "agentpost-sealed-copy/2/" || msg_id: a file renamed to
another msg_id does not open.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass

import nacl.bindings
import nacl.exceptions
import nacl.utils

from .errors import StorageError
from .kdf import HKDF_SALT, MSG_ID_RE, hkdf_sha256

#: Distinguishing mark of a sealed copy (the first field of the file). A plaintext record does not have it.
COPY_FORMAT = "agentpost-sealed-copy"
#: Format version of the copy FILE: 1 is a plaintext record (0.1.6), 2 is sealed (0.1.7+).
#: The record inside the ciphertext is the same as in 0.1.6 (`schema_version: 1` inside).
COPY_SCHEMA_VERSION = 2
COPY_ALG = "xchacha20poly1305-ietf"
COPY_KEY_SOURCE = "hkdf-sha256(identity_dh_sk)"
COPY_KEY_INFO = b"agentpost-local-copy-key-v1"
COPY_KID_INFO = b"agentpost-local-copy-kid-v1"

#: The start of every file written by `sealed_copy_bytes` (the key order is fixed).
#: Migration uses it to tell a sealed copy from a plaintext one without reading the whole file.
SEALED_PREFIX = ('{"format":"' + COPY_FORMAT + '"').encode("ascii")

_NONCE_BYTES = 24
_TAG_BYTES = 16


@dataclass(frozen=True)
class CopyKey:
    """The sealing key of one home's copies and its public identifier."""

    key: bytes
    kid: str

    def __repr__(self) -> str:  # the key never gets into a log or a traceback
        return f"CopyKey(kid={self.kid!r})"


def derive_copy_key(identity_dh_sk: bytes) -> CopyKey:
    """The copy key from the identity encryption key (see the module docstring)."""
    if not isinstance(identity_dh_sk, (bytes, bytearray)) or len(identity_dh_sk) != 32:
        raise ValueError("identity_dh_sk must be 32 bytes")
    key = hkdf_sha256(bytes(identity_dh_sk), HKDF_SALT, COPY_KEY_INFO, 32)
    kid = hkdf_sha256(bytes(identity_dh_sk), HKDF_SALT, COPY_KID_INFO, 8).hex()
    return CopyKey(key=key, kid=kid)


def _aad(msg_id: str) -> bytes:
    return f"{COPY_FORMAT}/{COPY_SCHEMA_VERSION}/{msg_id}".encode("ascii")


def is_sealed(obj: object) -> bool:
    """A sealed copy (any format version), not a plaintext 0.1.6 record."""
    return isinstance(obj, dict) and obj.get("format") == COPY_FORMAT


def seal_copy(plaintext: bytes, msg_id: str, key: CopyKey, *, nonce: bytes | None = None) -> dict:
    """Seal the bytes of a copy record under msg_id. `nonce` is only for deterministic tests."""
    if not isinstance(msg_id, str) or not MSG_ID_RE.fullmatch(msg_id):
        raise ValueError("msg_id must be a canonical lowercase UUIDv7")
    if nonce is None:
        nonce = nacl.utils.random(_NONCE_BYTES)
    if len(nonce) != _NONCE_BYTES:
        raise ValueError("nonce must be 24 bytes")
    ct = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        plaintext, _aad(msg_id), nonce, key.key)
    return {
        "format": COPY_FORMAT,
        "schema_version": COPY_SCHEMA_VERSION,
        "msg_id": msg_id,
        "enc": {"alg": COPY_ALG, "key": COPY_KEY_SOURCE, "kid": key.kid,
                "nonce": base64.b64encode(nonce).decode("ascii")},
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def sealed_copy_bytes(sealed: dict) -> bytes:
    """File bytes: compact ASCII JSON with a fixed key order (see SEALED_PREFIX)."""
    out = json.dumps(sealed, ensure_ascii=True, separators=(",", ":")) + "\n"
    raw = out.encode("ascii")
    assert raw.startswith(SEALED_PREFIX)
    return raw


def open_copy(sealed: dict, msg_id: str, key: CopyKey) -> bytes:
    """Open the sealed copy of msg_id. Any refusal is a StorageError with a clear reason.

    The order of checks gives the owner the exact reason, not "did not decrypt": format
    version -> fields -> whose copy (msg_id) -> whose key (kid) -> integrity (AEAD).
    """
    what = f"the stored copy of {msg_id}"
    version = sealed.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise StorageError(f"{what} is damaged: its format version is missing")
    if version > COPY_SCHEMA_VERSION:
        raise StorageError(f"{what} was written by a newer agentpost-client (copy format "
                           f"{version}); update the client to read it")
    if version != COPY_SCHEMA_VERSION:
        raise StorageError(f"{what} is damaged: unknown copy format {version}")
    enc = sealed.get("enc")
    if not isinstance(enc, dict) or enc.get("alg") != COPY_ALG or enc.get("key") != COPY_KEY_SOURCE:
        raise StorageError(f"{what} is sealed with an algorithm or key this client does not know")
    stored_id = sealed.get("msg_id")
    if stored_id != msg_id:
        shown = stored_id if isinstance(stored_id, str) and MSG_ID_RE.fullmatch(stored_id) \
            else "<invalid>"
        raise StorageError(f"{what} holds the copy of another message ({shown}): the file was "
                           "renamed or put there by hand")
    kid = enc.get("kid")
    if kid != key.kid:
        shown_kid = kid if isinstance(kid, str) and len(kid) <= 32 and kid.isalnum() else "<invalid>"
        raise StorageError(f"{what} was sealed under another key (key id {shown_kid}, this agent "
                           f"home's key id is {key.kid}): the file comes from another agent home, "
                           "or identity.json of this home was replaced after it was written — "
                           "it cannot be read with this identity")
    try:
        nonce = base64.b64decode(enc.get("nonce", ""), validate=True)
        ct = base64.b64decode(sealed.get("ciphertext", ""), validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise StorageError(f"{what} is damaged: {type(exc).__name__} in its encoding") from exc
    if len(nonce) != _NONCE_BYTES or len(ct) < _TAG_BYTES:
        raise StorageError(f"{what} is damaged: truncated nonce or ciphertext")
    try:
        return nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ct, _aad(msg_id), nonce,
                                                                         key.key)
    except nacl.exceptions.CryptoError as exc:
        raise StorageError(f"{what} does not open with this agent home's key: the file was "
                           "changed or damaged after it was written") from exc
