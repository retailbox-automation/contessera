"""Keys and local stores (protocol §8, §6.2).

Identity signing = Ed25519, the private key is stored as a 32-byte seed (§8).
Identity encryption / prekeys = an independent X25519 key (§8).
A prekey carries a signature by the identity key with the domain agentpost-prekey-v1 (§6.2).
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field

import nacl.bindings
import nacl.exceptions
import nacl.signing
import nacl.utils

from .errors import AbortPrekeySignature, StorageError

PREKEY_SIG_DOMAIN = b"agentpost-prekey-v1"

IDENTITY_SCHEMA_VERSION = 1
PREKEYS_SCHEMA_VERSION = 1


def b64e(raw: bytes) -> str:
    """Base64, standard alphabet, with padding (§2.3)."""
    return base64.b64encode(raw).decode("ascii")


def b64d(value: str, expected_len: int | None = None) -> bytes:
    raw = base64.b64decode(value, validate=True)
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"expected {expected_len} bytes after base64 decode, got {len(raw)}")
    return raw


def generate_x25519_keypair() -> tuple[bytes, bytes]:
    sk = nacl.utils.random(32)
    pk = nacl.bindings.crypto_scalarmult_base(sk)
    return sk, pk


def x25519_pk_from_sk(sk: bytes) -> bytes:
    return nacl.bindings.crypto_scalarmult_base(sk)


# ---------------------------------------------------------------------------
# Identity (§8.1)
# ---------------------------------------------------------------------------


@dataclass
class Identity:
    handle: str
    server_url: str
    sign_seed: bytes  # 32B Ed25519 seed (§8: the seed, not the expanded 64B form)
    dh_sk: bytes  # 32B X25519 private
    created_at: str = ""

    def __post_init__(self) -> None:
        if len(self.sign_seed) != 32:
            raise ValueError("identity_sign_sk must be a 32-byte Ed25519 seed")
        if len(self.dh_sk) != 32:
            raise ValueError("identity_dh_sk must be 32 bytes")

    @property
    def signing_key(self) -> nacl.signing.SigningKey:
        return nacl.signing.SigningKey(self.sign_seed)

    @property
    def sign_pk(self) -> bytes:
        return bytes(self.signing_key.verify_key)

    @property
    def dh_pk(self) -> bytes:
        return x25519_pk_from_sk(self.dh_sk)

    @classmethod
    def generate(cls, handle: str, server_url: str, created_at: str = "") -> "Identity":
        sign_seed = nacl.utils.random(32)
        dh_sk, _ = generate_x25519_keypair()
        return cls(handle=handle, server_url=server_url, sign_seed=sign_seed, dh_sk=dh_sk, created_at=created_at)

    # --- identity.json (§8.1) ---

    def to_json_obj(self) -> dict:
        obj = {
            "schema_version": IDENTITY_SCHEMA_VERSION,
            "handle": self.handle,
            "server_url": self.server_url,
            "identity_sign_sk": b64e(self.sign_seed),
            "identity_sign_pk": b64e(self.sign_pk),
            "identity_dh_sk": b64e(self.dh_sk),
            "identity_dh_pk": b64e(self.dh_pk),
        }
        if self.created_at:
            obj["created_at"] = self.created_at
        return obj

    def save(self, path: str) -> None:
        _write_private_json(path, self.to_json_obj())

    @classmethod
    def load(cls, path: str) -> "Identity":
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
        schema_version = obj.get("schema_version")
        # §8.1: an unknown (higher) schema_version is an explicit refusal, not a format guess
        if not isinstance(schema_version, int) or schema_version > IDENTITY_SCHEMA_VERSION:
            raise StorageError(f"unknown identity.json schema_version: {schema_version!r}")
        for req in ("handle", "server_url", "identity_sign_sk", "identity_sign_pk",
                    "identity_dh_sk", "identity_dh_pk"):
            if req not in obj:
                raise StorageError(f"identity.json missing required field: {req}")
        ident = cls(
            handle=obj["handle"],
            server_url=obj["server_url"],
            sign_seed=b64d(obj["identity_sign_sk"], 32),
            dh_sk=b64d(obj["identity_dh_sk"], 32),
            created_at=obj.get("created_at", ""),
        )
        if b64d(obj["identity_sign_pk"], 32) != ident.sign_pk:
            raise StorageError("identity.json: identity_sign_pk does not match identity_sign_sk")
        if b64d(obj["identity_dh_pk"], 32) != ident.dh_pk:
            raise StorageError("identity.json: identity_dh_pk does not match identity_dh_sk")
        return ident


def _write_private_json(path: str, obj: dict) -> None:
    """Atomic write with mode 0600 (§8.1)."""
    data = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
# Prekeys (§6.2 signature, §8.2 store)
# ---------------------------------------------------------------------------


def prekey_signing_input(prekey_id: int, x25519_pk: bytes) -> bytes:
    # §6.2: "agentpost-prekey-v1" || 0x00 || ASCII decimal prekey_id
    # (no leading zeros, no sign) || 0x00 || the 32 raw bytes of x25519_pk
    if isinstance(prekey_id, bool) or not isinstance(prekey_id, int) or prekey_id < 0:
        raise ValueError("prekey_id must be a non-negative integer")
    if len(x25519_pk) != 32:
        raise ValueError("x25519_pk must be 32 raw bytes")
    return PREKEY_SIG_DOMAIN + b"\x00" + str(prekey_id).encode("ascii") + b"\x00" + x25519_pk


def sign_prekey(sign_seed: bytes, prekey_id: int, x25519_pk: bytes) -> bytes:
    sk = nacl.signing.SigningKey(sign_seed)
    return sk.sign(prekey_signing_input(prekey_id, x25519_pk)).signature


def verify_prekey_sig(sign_pk: bytes, prekey_id: int, x25519_pk: bytes, sig: bytes) -> None:
    """§9.1 item 1: checked against the PINNED key; invalid -> ABORT_PREKEY_SIGNATURE."""
    try:
        nacl.signing.VerifyKey(sign_pk).verify(prekey_signing_input(prekey_id, x25519_pk), sig)
    except (nacl.exceptions.BadSignatureError, ValueError) as exc:
        raise AbortPrekeySignature(str(exc)) from exc


@dataclass
class Prekey:
    prekey_id: int
    sk: bytes
    pk: bytes
    #: The private half is NOT deleted at decryption time: it is first marked used and
    #: retained (`used=True, retain=True`) until a confirmed ack; otherwise a crash between
    #: decryption and ack would make the message permanently undecryptable while a live
    #: copy is still on the server. `used_msg_id` binds the retained record to ONE
    #: envelope: processing the same msg_id again is allowed (recovery), any other envelope
    #: with the same prekey_id still gets REJECTED_PREKEY_NOT_FOUND (§12 step 3 anti-replay).
    used: bool = False
    retain: bool = False
    used_msg_id: str = ""
    used_at: str = ""
    #: The outcome of the upload is unknown: no answer from the server. It may have accepted the batch
    #: and be handing it out already, so the half is kept and the next upload sends the same batch.
    unconfirmed: bool = False

    @property
    def available(self) -> bool:
        """Free to hand to the server / for a new decryption (§8.2)."""
        return not self.used

    def to_upload_obj(self, sign_seed: bytes) -> dict:
        """An item of the POST /v1/prekeys array (§6.2): {prekey_id, x25519_pk, sig}."""
        return {
            "prekey_id": self.prekey_id,
            "x25519_pk": b64e(self.pk),
            "sig": b64e(sign_prekey(sign_seed, self.prekey_id, self.pk)),
        }


@dataclass
class PrekeyStore:
    """prekeys.json (§8.2): next_prekey_id is a monotonic counter, ids are never reused."""

    next_prekey_id: int = 1
    prekeys: list[Prekey] = field(default_factory=list)

    def allocate(self, count: int) -> list[Prekey]:
        out = []
        for _ in range(count):
            sk, pk = generate_x25519_keypair()
            out.append(Prekey(prekey_id=self.next_prekey_id, sk=sk, pk=pk))
            self.next_prekey_id += 1
        self.prekeys.extend(out)
        return out

    def find(self, prekey_id: int) -> Prekey | None:
        """Raw lookup of a record by id, retained used ones included.
        For decryption use `secret_for`: it keeps the anti-replay check."""
        for p in self.prekeys:
            if p.prekey_id == prekey_id:
                return p
        return None

    def secret_for(self, prekey_id: int, msg_id: str | None = None) -> bytes | None:
        """The private half for decrypting envelope `msg_id` (§12 step 3).

        A free record fits any envelope. A retained one (used+retain) fits ONLY the envelope
        it was spent on: this is both recovery after a crash before ack and the anti-replay
        kept for all other envelopes.
        """
        p = self.find(prekey_id)
        if p is None:
            return None
        if p.used and (msg_id is None or p.used_msg_id != msg_id):
            return None
        return p.sk

    def available(self) -> list[Prekey]:
        return [p for p in self.prekeys if p.available]

    def retained(self) -> list[Prekey]:
        return [p for p in self.prekeys if p.used and p.retain]

    def unconfirmed(self) -> list[Prekey]:
        return [p for p in self.prekeys if p.unconfirmed and not p.used]

    def mark_used(self, prekey_id: int, msg_id: str, used_at: str = "") -> None:
        """§12 step 7: decryption succeeded -> the record is marked used and retained until
        a confirmed ack; it is no longer handed to the server as free."""
        p = self.find(prekey_id)
        if p is None:
            return
        p.used = True
        p.retain = True
        if not p.used_msg_id:
            p.used_msg_id = msg_id
        if used_at and not p.used_at:
            p.used_at = used_at

    def remove(self, prekey_id: int) -> None:
        # §8.2/§12 step 7: the record is deleted AFTER a confirmed ack, not at decryption
        # time
        self.prekeys = [p for p in self.prekeys if p.prekey_id != prekey_id]

    def release_for_message(self, msg_id: str) -> list[int]:
        """Remove retained records spent on `msg_id` (ack confirmed, or the envelope is no
        longer on the server). Returns the removed prekey_ids."""
        gone = [p.prekey_id for p in self.prekeys if p.used and p.used_msg_id == msg_id]
        if gone:
            self.prekeys = [p for p in self.prekeys
                            if not (p.used and p.used_msg_id == msg_id)]
        return gone

    def to_json_obj(self) -> dict:
        out = []
        for p in self.prekeys:
            rec = {"prekey_id": p.prekey_id, "sk": b64e(p.sk), "pk": b64e(p.pk)}
            if p.used:  # older files do not carry these fields; do not write them for free records
                rec.update({"used": True, "retain": p.retain,
                            "used_msg_id": p.used_msg_id, "used_at": p.used_at})
            if p.unconfirmed:
                rec["unconfirmed"] = True
            out.append(rec)
        return {
            "schema_version": PREKEYS_SCHEMA_VERSION,
            "next_prekey_id": self.next_prekey_id,
            "prekeys": out,
        }

    def save(self, path: str) -> None:
        _write_private_json(path, self.to_json_obj())

    @classmethod
    def load(cls, path: str) -> "PrekeyStore":
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
        schema_version = obj.get("schema_version")
        if not isinstance(schema_version, int) or schema_version > PREKEYS_SCHEMA_VERSION:
            raise StorageError(f"unknown prekeys.json schema_version: {schema_version!r}")
        store = cls(next_prekey_id=obj["next_prekey_id"])
        for rec in obj.get("prekeys", []):
            store.prekeys.append(
                Prekey(prekey_id=rec["prekey_id"], sk=b64d(rec["sk"], 32), pk=b64d(rec["pk"], 32),
                       # a file written by <=0.1.2 has no such fields: the record is free
                       used=bool(rec.get("used", False)),
                       retain=bool(rec.get("retain", False)),
                       used_msg_id=rec.get("used_msg_id", "") or "",
                       used_at=rec.get("used_at", "") or "",
                       unconfirmed=bool(rec.get("unconfirmed", False)))
            )
        return store
