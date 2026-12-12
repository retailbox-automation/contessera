"""Corrupted or truncated exports are refused without writing to disk."""

import pytest

from agentpost_client.crypto.errors import StorageError
from agentpost_client.crypto.keys import Identity
from agentpost_client.identity_backup import export_identity, import_identity

PASSPHRASE = "a synthetic passphrase not from a real user"


@pytest.fixture(scope="module")
def good_backup(tmp_path_factory):
    root = tmp_path_factory.mktemp("backup")
    source = root / "source"
    source.mkdir(mode=0o700)
    Identity.generate("test-backup", "https://backup.test").save(str(source / "identity.json"))
    backup = root / "backup.apid"
    export_identity(source, backup, PASSPHRASE)
    return backup.read_bytes()


def _damage(data: bytes, how: str) -> bytes:
    if how == "empty":
        return b""
    if how == "magic-only":
        return data[:5]
    if how == "header-cut":
        return data[:12]
    if how == "salt-cut":
        return data[:25]
    if how == "half":
        return data[: len(data) // 2]
    if how == "last-byte-cut":
        return data[:-1]
    if how == "flipped-ciphertext":
        return data[:-10] + bytes([data[-10] ^ 0x01]) + data[-9:]
    if how == "flipped-salt":
        return data[:20] + bytes([data[20] ^ 0x80]) + data[21:]
    if how == "wrong-magic":
        return b"APIX" + data[4:]
    if how == "future-version":
        return b"APID\x09" + data[5:]
    if how == "trailing-garbage":
        return data + b"\x00" * 7
    raise AssertionError(how)


@pytest.mark.parametrize("how", ["empty", "magic-only", "header-cut", "salt-cut", "half",
                                 "last-byte-cut", "flipped-ciphertext", "flipped-salt",
                                 "wrong-magic", "future-version", "trailing-garbage"])
def test_damaged_backup_is_refused_and_nothing_is_written(tmp_path, good_backup, how):
    backup = tmp_path / "damaged.apid"
    backup.write_bytes(_damage(good_backup, how))
    dest = tmp_path / "restored"
    with pytest.raises(StorageError) as exc:
        import_identity(backup, dest, PASSPHRASE)
    assert "invalid backup or incorrect passphrase" in str(exc.value)
    assert not dest.exists()


def test_missing_backup_file_is_refused(tmp_path):
    with pytest.raises(StorageError):
        import_identity(tmp_path / "absent.apid", tmp_path / "restored", PASSPHRASE)
    assert not (tmp_path / "restored").exists()


def test_backup_that_is_a_directory_is_refused(tmp_path):
    (tmp_path / "dir.apid").mkdir()
    with pytest.raises(StorageError):
        import_identity(tmp_path / "dir.apid", tmp_path / "restored", PASSPHRASE)
    assert not (tmp_path / "restored").exists()
