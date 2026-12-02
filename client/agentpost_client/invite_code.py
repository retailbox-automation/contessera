"""The AP1 invite string and the proof of acceptance (protocol §14.5).

Why. The owner sees on their page "Is this Ivan? ✓ Came through your invite" and confirms
the contact with one button, without the 30 digits. The check mark is set by the inviter's
client, not by the server: the server does not know the secret from the string, so it can
neither forge the acceptance nor swap the parties' keys unnoticed.

What is in the string (`AP1-` + unpadded base32, case-insensitive):

- `auth`:  origin of the inviter's server (`https://host[:port]`; http only for loopback);
- `token`: the §14.1 server invite token (32 bytes before base64url);
- `s`:     a secret created by the inviter's CLIENT; it never goes to the server;
- `fpA`:   fingerprint of the inviter's handle and both identity keys (`identity_fingerprint`);
- `chk`:   a checksum: a string damaged in forwarding gives a clear error, not a false
            "the server swapped the key".

The accepting side (B) checks the inviter's keys from the accept answer against `fpA` BEFORE
pinning and puts `invite_proof = HMAC-SHA256(HKDF(s), T)` into accept, where `T` binds the
token, the server, `fpA` and the handle to B's own keys. The inviter (A) recomputes the HMAC
with its `s` over the keys from `contact.paired`.

Deliberately not a link to the server: a page behind a link is served by the server, and a
malicious server would read the secret from the URL fragment in the person's browser.

Cryptography only from `cryptography.hazmat` (HKDF, HMAC) and hashlib SHA-256; no home-made
primitives.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto.keys import _write_private_json

PREFIX = "AP1-"
VERSION = 0x01
TOKEN_RAW_LEN = 32
SECRET_LEN = 16
FP_LEN = 16
CHK_LEN = 4
PROOF_LEN = 32
MAX_AUTH_LEN = 200
MAX_LABEL_LEN = 64

IDFP_DOMAIN = b"agentpost-idfp-v1"
PROOF_INFO = b"agentpost-invite-proof-v1"
CHK_DOMAIN = b"agentpost-invite-code-v1"

#: The string is searched for inside any text: agents are often forwarded a whole message.
#: base32 (RFC 4648): no `_`/`*`/`~`, which messengers turn into markup.
CODE_RE = re.compile(r"AP1-([A-Za-z2-7\s]{40,600})", re.IGNORECASE)
_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_HOST_RE = re.compile(r"^[a-z0-9.-]{1,190}$")
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]"}

INVITES_SCHEMA_VERSION = 1
#: How long to keep an invite record after it expires: the `contact.paired` system message
#: lives on the server up to 7 days (§15.4) and may arrive again; the record is needed to recognise it.
KEEP_AFTER_EXPIRY = timedelta(days=8)


class InviteCodeError(ValueError):
    """The invite string cannot be parsed: damaged, another version or another format."""


@dataclass(frozen=True)
class InviteCode:
    auth: str
    token: str
    secret: bytes
    fp: bytes


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------

def _b32e(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=").lower()


def _b32d(text: str) -> bytes:
    s = "".join(text.split()).upper()
    s += "=" * (-len(s) % 8)
    try:
        return base64.b32decode(s)
    except (binascii.Error, ValueError) as exc:
        raise InviteCodeError("invite code is not valid base32") from exc


def _token_raw(token: str) -> bytes:
    if not _TOKEN_RE.fullmatch(token or ""):
        raise InviteCodeError("invite token must match ^[A-Za-z0-9_-]{43}$ (§14.1)")
    raw = base64.urlsafe_b64decode(token + "=")
    if len(raw) != TOKEN_RAW_LEN or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != token:
        raise InviteCodeError("invite token is not canonical base64url of 32 bytes (§14.1)")
    return raw


def normalize_auth(server_url: str) -> str:
    """Server origin: `https://host[:port]`; http only for loopback (§4.1). Path, query and
    fragment are not allowed: the string names a server, not a page."""
    parts = urlsplit((server_url or "").strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host or parts.username or parts.password:
        raise InviteCodeError("server origin must be scheme://host[:port]")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise InviteCodeError("server origin must not carry a path, query or fragment")
    try:
        port = parts.port
    except ValueError as exc:
        raise InviteCodeError("server origin has an invalid port") from exc
    netloc_host = f"[{host}]" if ":" in host else host
    is_loopback = netloc_host in _LOOPBACK_HOSTS
    if scheme == "https":
        pass
    elif scheme == "http" and is_loopback:
        pass
    else:
        raise InviteCodeError("server origin must be https (http only on loopback, §4.1)")
    if ":" in host:
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise InviteCodeError("server origin host is not valid") from exc
    elif not _HOST_RE.fullmatch(host):
        raise InviteCodeError("server origin host is not valid")
    auth = f"{scheme}://{netloc_host}" + (f":{port}" if port is not None else "")
    if len(auth) > MAX_AUTH_LEN:
        raise InviteCodeError("server origin is too long")
    return auth


def encode_invite(auth: str, token: str, secret: bytes, fp: bytes) -> str:
    auth = normalize_auth(auth)
    if len(secret) != SECRET_LEN or len(fp) != FP_LEN:
        raise InviteCodeError("secret and fingerprint must be 16 bytes each")
    a = auth.encode("ascii")
    body = bytes([VERSION, len(a)]) + a + _token_raw(token) + secret + fp
    chk = hashlib.sha256(CHK_DOMAIN + body).digest()[:CHK_LEN]
    return PREFIX + _b32e(body + chk)


def find_invite_code(text: str) -> str | None:
    """The first `AP1-...` string in the text (or None). Spaces and line breaks inside it
    (messengers wrap long strings) are dropped."""
    m = CODE_RE.search(text or "")
    if not m:
        return None
    return PREFIX + "".join(m.group(1).split())


def _code_body(code: str) -> str:
    """The string body of exactly the length its header declares: words stuck to the string
    after it ("... thanks", "Sent from my iPhone") are dropped instead of spoiling it."""
    body = code[len(PREFIX):]
    if len(body) < 8:
        return body
    head = _b32d(body[:8])  # 8 base32 characters = 5 bytes: version and auth length
    if head[0] != VERSION:
        return body
    total = 2 + head[1] + TOKEN_RAW_LEN + SECRET_LEN + FP_LEN + CHK_LEN
    return body[:-(-total * 8 // 5)]


def decode_invite(text: str) -> InviteCode:
    code = find_invite_code(text)
    if code is None:
        raise InviteCodeError("no AP1-… invite code in the text")
    raw = _b32d(_code_body(code))
    if len(raw) < 2:
        raise InviteCodeError("invite code is truncated")
    if raw[0] != VERSION:
        # the first byte may have been damaged in forwarding: name both possible causes
        raise InviteCodeError("invite code is damaged or was made by a newer client "
                              f"(version {raw[0]}): copy it again in full or update the client")
    alen = raw[1]
    expected = 2 + alen + TOKEN_RAW_LEN + SECRET_LEN + FP_LEN + CHK_LEN
    if len(raw) != expected:
        raise InviteCodeError("invite code is truncated or damaged (copy the whole code)")
    body, chk = raw[:-CHK_LEN], raw[-CHK_LEN:]
    if not hmac.compare_digest(hashlib.sha256(CHK_DOMAIN + body).digest()[:CHK_LEN], chk):
        raise InviteCodeError("invite code is damaged (checksum mismatch): copy it again in full")
    try:
        auth_raw = body[2:2 + alen].decode("ascii")
    except UnicodeDecodeError as exc:
        raise InviteCodeError("invite code server origin is not ASCII") from exc
    auth = normalize_auth(auth_raw)
    if auth != auth_raw:
        raise InviteCodeError("invite code server origin is not canonical")
    off = 2 + alen
    token = base64.urlsafe_b64encode(body[off:off + TOKEN_RAW_LEN]).rstrip(b"=").decode("ascii")
    off += TOKEN_RAW_LEN
    secret = body[off:off + SECRET_LEN]
    off += SECRET_LEN
    fp = body[off:off + FP_LEN]
    return InviteCode(auth=auth, token=token, secret=secret, fp=fp)


# ---------------------------------------------------------------------------
# Fingerprint and proof
# ---------------------------------------------------------------------------

def identity_fingerprint(handle: str, ed25519_pk: bytes, x25519_pk: bytes) -> bytes:
    """`SHA-256("agentpost-idfp-v1" ‖ 0x00 ‖ handle ‖ 0x00 ‖ ed25519_pk ‖ x25519_pk)[:16]`."""
    if not _HANDLE_RE.fullmatch(handle or ""):
        raise InviteCodeError("handle does not match ^[a-z0-9][a-z0-9-]{2,31}$ (§6.1)")
    if len(ed25519_pk) != 32 or len(x25519_pk) != 32:
        raise InviteCodeError("identity keys must be 32 bytes each")
    digest = hashlib.sha256(IDFP_DOMAIN + b"\x00" + handle.encode("ascii") + b"\x00"
                            + ed25519_pk + x25519_pk).digest()
    return digest[:FP_LEN]


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(2, "big") + b


def proof_transcript(token: str, auth: str, fp_a: bytes, handle_b: str,
                     ed25519_pk_b: bytes, x25519_pk_b: bytes) -> bytes:
    """T = domain ‖ 0x00 ‖ SHA-256(token) ‖ lp(auth) ‖ fpA ‖ lp(handle_B) ‖ ed_B ‖ x_B."""
    if not _HANDLE_RE.fullmatch(handle_b or ""):
        raise InviteCodeError("handle does not match ^[a-z0-9][a-z0-9-]{2,31}$ (§6.1)")
    if len(fp_a) != FP_LEN or len(ed25519_pk_b) != 32 or len(x25519_pk_b) != 32:
        raise InviteCodeError("bad fingerprint or key length")
    return (PROOF_INFO + b"\x00" + hashlib.sha256(token.encode("ascii")).digest()
            + _lp(auth.encode("ascii")) + fp_a + _lp(handle_b.encode("ascii"))
            + ed25519_pk_b + x25519_pk_b)


def invite_proof(secret: bytes, token: str, auth: str, fp_a: bytes, handle_b: str,
                 ed25519_pk_b: bytes, x25519_pk_b: bytes) -> bytes:
    if len(secret) != SECRET_LEN:
        raise InviteCodeError("invite secret must be 16 bytes")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=PROOF_INFO).derive(secret)
    mac = crypto_hmac.HMAC(key, hashes.SHA256())
    mac.update(proof_transcript(token, auth, fp_a, handle_b, ed25519_pk_b, x25519_pk_b))
    return mac.finalize()


def proof_matches(proof: bytes, secret: bytes, token: str, auth: str, fp_a: bytes,
                  handle_b: str, ed25519_pk_b: bytes, x25519_pk_b: bytes) -> bool:
    try:
        expected = invite_proof(secret, token, auth, fp_a, handle_b, ed25519_pk_b, x25519_pk_b)
    except InviteCodeError:
        return False
    return len(proof) == PROOF_LEN and hmac.compare_digest(expected, proof)


# ---------------------------------------------------------------------------
# The name the owner gave the invite
# ---------------------------------------------------------------------------

_DROP_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def clean_label(name: str | None) -> str:
    """NFC; no control or formatting characters (bidi, zero-width), surrogates or unassigned
    code points; whitespace collapsed; at most 64 characters. The name is set by the inviting
    owner, not by the one who arrives: the newcomer cannot call themselves "Ivan" on someone
    else's page."""
    if not name:
        return ""
    s = unicodedata.normalize("NFC", str(name))
    s = "".join(ch for ch in s if unicodedata.category(ch) not in _DROP_CATEGORIES)
    s = " ".join(s.split())
    return s[:MAX_LABEL_LEN].strip()


# ---------------------------------------------------------------------------
# Local invite records: {home}/invites.json, 0600
# ---------------------------------------------------------------------------

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class InviteRecord:
    token: str
    secret: bytes
    auth: str
    label: str = ""
    created_at: str = ""
    expires_at: str = ""
    #: the handle this secret has already proven acceptance for (empty: nobody yet)
    used_by: str = ""
    used_at: str = ""
    #: key fingerprint of the contact that proved the invite (hex), so that burning removes
    #: the mark from exactly this pairing, not from a future honest re-pairing of the same handle
    used_fp: str = ""
    #: a second claimant with a valid proof for the same invite: the server broke one-time
    #: use (§14.1); the invite is burned and nobody gets the check mark.
    burned: bool = False

    def to_obj(self) -> dict:
        return {"token": self.token, "secret": base64.b64encode(self.secret).decode("ascii"),
                "auth": self.auth, "label": self.label, "created_at": self.created_at,
                "expires_at": self.expires_at, "used_by": self.used_by,
                "used_at": self.used_at, "used_fp": self.used_fp, "burned": self.burned}

    @classmethod
    def from_obj(cls, obj: dict) -> "InviteRecord":
        secret = base64.b64decode(obj["secret"], validate=True)
        if len(secret) != SECRET_LEN:
            raise ValueError("invite secret must be 16 bytes")
        return cls(token=str(obj["token"]), secret=secret, auth=str(obj["auth"]),
                   label=str(obj.get("label") or ""), created_at=str(obj.get("created_at") or ""),
                   expires_at=str(obj.get("expires_at") or ""),
                   used_by=str(obj.get("used_by") or ""), used_at=str(obj.get("used_at") or ""),
                   used_fp=str(obj.get("used_fp") or ""), burned=bool(obj.get("burned", False)))


@dataclass
class InviteStore:
    path: str
    records: list[InviteRecord] = field(default_factory=list)
    #: records that could not be read (a broken file does not stop receiving, it only
    #: removes the check mark; the number is shown to the owner)
    unreadable: int = 0

    @classmethod
    def load(cls, path: str) -> "InviteStore":
        store = cls(path=path)
        if not os.path.exists(path):
            return store
        try:
            with open(path, encoding="utf-8") as f:
                obj = json.load(f)
        except (OSError, ValueError):
            store.unreadable = 1
            return store
        version = obj.get("schema_version") if isinstance(obj, dict) else None
        if not isinstance(version, int) or version > INVITES_SCHEMA_VERSION:
            store.unreadable = 1
            return store
        for rec in obj.get("invites") or []:
            try:
                store.records.append(InviteRecord.from_obj(rec))
            except (KeyError, TypeError, ValueError, binascii.Error):
                store.unreadable += 1
        return store

    def save(self) -> None:
        """Write (0600, atomically). A file that could not be read in full is first moved
        aside as `invites.json.bad-<time>`: silently overwriting it would lose the secrets of
        open invites."""
        self.prune()
        if self.unreadable and os.path.exists(self.path):
            stamp = _now().strftime("%Y%m%dT%H%M%SZ")
            os.replace(self.path, f"{self.path}.bad-{stamp}")
            self.unreadable = 0
        _write_private_json(self.path, {"schema_version": INVITES_SCHEMA_VERSION,
                                        "invites": [r.to_obj() for r in self.records]})

    def burned_marks(self) -> set[tuple[str, str]]:
        """(handle, key fingerprint) of contacts whose "came through an invite" mark was
        removed by burning the invite (a second claimant, §14.5 A item 3)."""
        return {(r.used_by, r.used_fp) for r in self.records if r.burned and r.used_by}

    def prune(self, now: datetime | None = None) -> None:
        now = now or _now()
        keep = []
        for r in self.records:
            exp = _parse_iso(r.expires_at)
            # burned ones are never deleted: they remove the mark from stale copies
            if not r.burned and exp is not None and exp + KEEP_AFTER_EXPIRY < now:
                continue
            keep.append(r)
        self.records = keep

    def add(self, rec: InviteRecord) -> None:
        self.records.append(rec)

    def match(self, proof: bytes, fp_a: bytes, handle_b: str, ed25519_pk_b: bytes,
              x25519_pk_b: bytes, established_at: str = "") -> InviteRecord | None:
        """The record whose secret yields this proof. Tries every record (there are a few),
        comparing in constant time. Acceptance after the invite expiry does not count."""
        when = _parse_iso(established_at) or _now()
        for r in self.records:
            exp = _parse_iso(r.expires_at)
            if exp is not None and when > exp + timedelta(minutes=5):
                continue
            if proof_matches(proof, r.secret, r.token, r.auth, fp_a, handle_b,
                             ed25519_pk_b, x25519_pk_b):
                return r
        return None


def new_secret() -> bytes:
    return secrets.token_bytes(SECRET_LEN)


def iter_open(records: Iterable[InviteRecord]) -> list[InviteRecord]:
    now = _now()
    out = []
    for r in records:
        exp = _parse_iso(r.expires_at)
        if not r.used_by and not r.burned and (exp is None or exp > now):
            out.append(r)
    return out


__all__ = [
    "PREFIX", "InviteCode", "InviteCodeError", "InviteRecord", "InviteStore", "clean_label",
    "decode_invite", "encode_invite", "find_invite_code", "identity_fingerprint",
    "invite_proof", "iter_open", "new_secret", "normalize_auth", "proof_matches",
    "proof_transcript", "_iso", "_now", "_parse_iso",
]
