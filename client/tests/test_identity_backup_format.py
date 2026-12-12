"""APID v2 records Argon2id settings, while v1 backups remain readable."""

import base64
import json
import struct

import pytest
from nacl import pwhash, secret, utils

from agentpost_client import identity_backup
from agentpost_client.crypto.errors import StorageError
from agentpost_client.crypto.keys import Identity
from agentpost_client.identity_backup import export_identity, import_identity

PASSPHRASE = "a synthetic passphrase not from a real user"


def _source(tmp_path):
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    identity = Identity.generate("test-backup", "https://backup.test")
    identity.save(str(source / "identity.json"))
    return source, identity


def _header(data: bytes):
    magic, alg, ops, mem = struct.unpack(">5sBIQ", data[:18])
    return magic, alg, ops, mem


def test_new_backup_is_version_2_with_moderate_argon2id_in_header(tmp_path):
    source, _ = _source(tmp_path)
    backup = tmp_path / "backup.apid"
    export_identity(source, backup, PASSPHRASE)
    magic, alg, ops, mem = _header(backup.read_bytes())
    assert magic == b"APID\x02"
    assert alg == identity_backup.ALG_ARGON2ID13
    assert ops >= pwhash.argon2id.OPSLIMIT_MODERATE
    assert mem >= pwhash.argon2id.MEMLIMIT_MODERATE


def test_import_uses_parameters_from_the_header(tmp_path, monkeypatch):
    # Read a file using its recorded valid parameters,
    # not the current export defaults.
    source, identity = _source(tmp_path)
    backup = tmp_path / "backup.apid"
    monkeypatch.setattr(identity_backup, "EXPORT_OPSLIMIT", pwhash.argon2id.OPSLIMIT_MODERATE + 1)
    export_identity(source, backup, PASSPHRASE)
    monkeypatch.undo()
    assert _header(backup.read_bytes())[2] == pwhash.argon2id.OPSLIMIT_MODERATE + 1
    import_identity(backup, tmp_path / "restored", PASSPHRASE)
    assert Identity.load(str(tmp_path / "restored" / "identity.json")).sign_pk == identity.sign_pk


def _legacy_v1_backup(source, path):
    """Legacy export used INTERACTIVE settings without parameters in the header."""
    files = {"identity.json": base64.b64encode((source / "identity.json").read_bytes()).decode()}
    salt = utils.random(pwhash.argon2id.SALTBYTES)
    key = pwhash.argon2id.kdf(secret.SecretBox.KEY_SIZE, PASSPHRASE.encode(), salt,
                              opslimit=pwhash.argon2id.OPSLIMIT_INTERACTIVE,
                              memlimit=pwhash.argon2id.MEMLIMIT_INTERACTIVE)
    payload = json.dumps(files, separators=(",", ":")).encode()
    path.write_bytes(b"APID\x01" + salt + secret.SecretBox(key).encrypt(payload))


def test_version_1_backup_still_imports(tmp_path):
    source, identity = _source(tmp_path)
    backup = tmp_path / "legacy.apid"
    _legacy_v1_backup(source, backup)
    import_identity(backup, tmp_path / "restored", PASSPHRASE)
    assert Identity.load(str(tmp_path / "restored" / "identity.json")).sign_pk == identity.sign_pk


@pytest.mark.parametrize("field,value", [
    ("alg", 7),                                                # unknown algorithm
    ("ops", pwhash.argon2id.OPSLIMIT_INTERACTIVE - 1),         # below the minimum
    ("ops", 1000),                                             # excessive derivation work
    ("mem", pwhash.argon2id.MEMLIMIT_INTERACTIVE // 2),        # below the minimum
    ("mem", 64 * 1024 ** 3),                                   # reject 64 GiB without allocating it
])
def test_header_out_of_bounds_is_refused_before_key_derivation(tmp_path, monkeypatch, field, value):
    source, _ = _source(tmp_path)
    backup = tmp_path / "backup.apid"
    export_identity(source, backup, PASSPHRASE)
    data = bytearray(backup.read_bytes())
    _, alg, ops, mem = _header(bytes(data))
    alg, ops, mem = {"alg": (value, ops, mem), "ops": (alg, value, mem), "mem": (alg, ops, value)}[field]
    data[5:18] = struct.pack(">BIQ", alg, ops, mem)
    backup.write_bytes(bytes(data))

    def no_kdf(*_a, **_k):
        raise AssertionError("key derivation must not run on an out-of-bounds header")

    monkeypatch.setattr(identity_backup.pwhash.argon2id, "kdf", no_kdf)
    with pytest.raises(StorageError):
        import_identity(backup, tmp_path / "restored", PASSPHRASE)
    assert not (tmp_path / "restored").exists()


def test_open_invitations_travel_with_the_identity(tmp_path):
    # The AP1 invitation secrets are stored in invites.json.
    # Restoring it is necessary to verify acceptance under §14.5.
    source, _ = _source(tmp_path)
    invites = {"schema_version": 1, "invites": [{"token": "t" * 43, "secret": "c2VjcmV0"}]}
    (source / "invites.json").write_text(json.dumps(invites), encoding="utf-8")
    backup = tmp_path / "backup.apid"
    export_identity(source, backup, PASSPHRASE)
    assert b"secret" not in backup.read_bytes()
    import_identity(backup, tmp_path / "restored", PASSPHRASE)
    restored = tmp_path / "restored" / "invites.json"
    assert json.loads(restored.read_text(encoding="utf-8")) == invites
    assert oct(restored.stat().st_mode & 0o777) == "0o600"
