"""Export and import an encrypted local identity and prekey state without a network.

APID\x02 uses Argon2id and SecretBox. The header carries the KDF parameters.
Import checks them against the supported bounds before deriving a key. The
export settings are MODERATE (three passes, 256 MiB).

A transfer creates a second copy of the same identity. Stop the source agent
before running the imported copy to avoid prekey collisions. A regular export
leaves a warning marker in transfer.json; --backup-only leaves it unchanged.
The marker is never included in the exported file.

Older APID\x01 backups with fixed INTERACTIVE parameters remain readable.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import stat
import struct

from nacl import exceptions, pwhash, secret, utils

from .crypto.errors import StorageError

_MAGIC_V1 = b"APID\x01"
_MAGIC = b"APID\x02"
_HEADER = struct.Struct(">BIQ")  # alg, opslimit, memlimit
ALG_ARGON2ID13 = 2
EXPORT_OPSLIMIT = pwhash.argon2id.OPSLIMIT_MODERATE
EXPORT_MEMLIMIT = pwhash.argon2id.MEMLIMIT_MODERATE
_OPS_BOUNDS = (pwhash.argon2id.OPSLIMIT_INTERACTIVE, pwhash.argon2id.OPSLIMIT_SENSITIVE)
_MEM_BOUNDS = (pwhash.argon2id.MEMLIMIT_INTERACTIVE, pwhash.argon2id.MEMLIMIT_SENSITIVE)
_NAMES = ("identity.json", "prekeys.json", "contacts.json", "config.json", "invites.json")
_MAX_BYTES = 8 * 1024 * 1024
TRANSFER_MARKER = "transfer.json"
CLONE_WARNING = (
    "this identity was exported for transfer: stop the agent on the source copy and run it on one "
    "machine only — two running copies collide on prekey numbers and messages lose forward secrecy"
)


def transfer_warning(home: str | Path) -> str | None:
    """Return the transfer warning if a source marker exists, even if it is damaged.
    """
    path = Path(home) / TRANSFER_MARKER
    if not path.exists():
        return None
    try:
        when = json.loads(path.read_text(encoding="utf-8")).get("exported_for_transfer")
    except (OSError, ValueError, AttributeError):
        when = None
    return f"{CLONE_WARNING} (exported {when})" if isinstance(when, str) else CLONE_WARNING


def _mark_source(home: Path) -> None:
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    marker = home / TRANSFER_MARKER
    tmp = home / f".{TRANSFER_MARKER}.tmp"
    tmp.unlink(missing_ok=True)
    _write_new_file(tmp, json.dumps({"exported_for_transfer": stamp}).encode("ascii"))
    os.replace(tmp, marker)


def _read_private(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise StorageError("backup input must be a regular file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise StorageError("backup input exceeds its size limit")
    return data


def _box(passphrase: str, salt: bytes, opslimit: int, memlimit: int) -> secret.SecretBox:
    return secret.SecretBox(pwhash.argon2id.kdf(
        secret.SecretBox.KEY_SIZE, passphrase.encode("utf-8"), salt,
        opslimit=opslimit, memlimit=memlimit,
    ))


def _split(encrypted: bytes) -> tuple[bytes, int, int, bytes]:
    """Read (salt, opslimit, memlimit, ciphertext) from a supported format."""
    salt_len = pwhash.argon2id.SALTBYTES
    if encrypted.startswith(_MAGIC_V1):
        rest = encrypted[len(_MAGIC_V1):]
        ops, mem = pwhash.argon2id.OPSLIMIT_INTERACTIVE, pwhash.argon2id.MEMLIMIT_INTERACTIVE
    elif encrypted.startswith(_MAGIC) and len(encrypted) >= len(_MAGIC) + _HEADER.size:
        alg, ops, mem = _HEADER.unpack_from(encrypted, len(_MAGIC))
        if alg != ALG_ARGON2ID13 or not (_OPS_BOUNDS[0] <= ops <= _OPS_BOUNDS[1]) \
                or not (_MEM_BOUNDS[0] <= mem <= _MEM_BOUNDS[1]):
            raise ValueError
        rest = encrypted[len(_MAGIC) + _HEADER.size:]
    else:
        raise ValueError
    if len(rest) <= salt_len:
        raise ValueError
    return rest[:salt_len], ops, mem, rest[salt_len:]


def export_identity(home: Path, backup: Path, passphrase: str, *, backup_only: bool = False) -> dict:
    """Write an encrypted identity to a new file. Unless backup_only is set, mark
    the source identity as exported for transfer. Backup-only does not clear
    an existing transfer marker.
    """
    if len(passphrase) < 12:
        raise StorageError("use a backup passphrase of at least 12 characters")
    try:
        files = {}
        for name in _NAMES:
            try:
                files[name] = base64.b64encode(_read_private(home / name, _MAX_BYTES)).decode("ascii")
            except FileNotFoundError:
                if name == "identity.json":
                    raise
        payload = json.dumps(files, separators=(",", ":")).encode("ascii")
        if len(payload) > _MAX_BYTES:
            raise StorageError("backup payload exceeds its size limit")
        salt = utils.random(pwhash.argon2id.SALTBYTES)
        header = _MAGIC + _HEADER.pack(ALG_ARGON2ID13, EXPORT_OPSLIMIT, EXPORT_MEMLIMIT)
        encrypted = header + salt + _box(passphrase, salt, EXPORT_OPSLIMIT, EXPORT_MEMLIMIT).encrypt(payload)
        _write_new_file(backup, encrypted)
    except OSError:
        raise StorageError("cannot write backup: check source and choose an unused destination") from None
    if backup_only:
        return {}
    try:
        _mark_source(home)
    except OSError:
        # The backup is written, so warn now if the source cannot warn later.
        return {"warning": CLONE_WARNING, "source_marked": False}
    return {"warning": CLONE_WARNING}


def _write_new_file(path: Path, data: bytes) -> None:
    """Write a new 0600 file without replacing an existing one or using hard links.
    Remove the newly created file if writing it fails.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    _fsync_dir(path.parent)


def _fsync_dir(directory: Path) -> None:
    # Sync the directory entry where the filesystem supports it.
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def import_identity(backup: Path, home: Path, passphrase: str) -> dict:
    overhead = len(_MAGIC) + _HEADER.size + pwhash.argon2id.SALTBYTES + 64
    try:
        encrypted = _read_private(backup, _MAX_BYTES + overhead)
        salt, ops, mem, sealed = _split(encrypted)
        payload = _box(passphrase, salt, ops, mem).decrypt(sealed)
        files = json.loads(payload)
        if not isinstance(files, dict) or "identity.json" not in files or files.keys() - set(_NAMES):
            raise ValueError
        contents = {name: base64.b64decode(data, validate=True) for name, data in files.items()}
        if not all(isinstance(json.loads(data), dict) for data in contents.values()):
            raise ValueError
    except (OSError, exceptions.CryptoError, ValueError, TypeError):
        raise StorageError("invalid backup or incorrect passphrase") from None

    # Use a separate directory without overwriting existing state.
    created: list[Path] = []
    owns_home = False
    try:
        home.mkdir(mode=0o700)
        owns_home = True
        for name in _NAMES[1:] + _NAMES[:1]:  # write identity.json last
            if name not in contents:
                continue
            target = home / name
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(target)
            with os.fdopen(fd, "wb") as stream:
                stream.write(contents[name])
    except OSError:
        for target in created:
            target.unlink(missing_ok=True)
        if owns_home:
            try:
                home.rmdir()
            except OSError:
                pass  # do not touch files created by anything else
        raise StorageError("restore requires a new, unused state directory") from None
    return {"warning": CLONE_WARNING}
