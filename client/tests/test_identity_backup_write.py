"""Exports can be written on filesystems without hard links."""

import errno
import os
import stat

import pytest

from agentpost_client import identity_backup
from agentpost_client.crypto.errors import StorageError
from agentpost_client.crypto.keys import Identity, PrekeyStore
from agentpost_client.identity_backup import export_identity, import_identity

PASSPHRASE = "a synthetic passphrase not from a real user"


def _source(tmp_path):
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    Identity.generate("test-backup", "https://backup.test").save(str(source / "identity.json"))
    store = PrekeyStore()
    store.allocate(2)
    store.save(str(source / "prekeys.json"))
    return source


def test_export_works_where_hard_links_are_not_supported(tmp_path, monkeypatch):
    def no_links(*_args, **_kwargs):
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_links)
    source = _source(tmp_path)
    backup = tmp_path / "backup.apid"
    export_identity(source, backup, PASSPHRASE)
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    import_identity(backup, tmp_path / "restored", PASSPHRASE)
    assert (tmp_path / "restored" / "identity.json").exists()
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".apid-")]


def test_export_fsyncs_file_and_directory(tmp_path, monkeypatch):
    synced = []
    real_fsync = os.fsync

    def tracking_fsync(fd):
        synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", tracking_fsync)
    export_identity(_source(tmp_path), tmp_path / "backup.apid", PASSPHRASE)
    assert False in synced and True in synced


def test_failed_write_leaves_no_partial_file(tmp_path, monkeypatch):
    source = _source(tmp_path)
    backup = tmp_path / "backup.apid"
    real_write = os.write

    def failing_write(fd, data):
        if stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_ino == os.stat(backup).st_ino:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(fd, data)

    monkeypatch.setattr(identity_backup.os, "write", failing_write)
    with pytest.raises(StorageError):
        export_identity(source, backup, PASSPHRASE)
    assert not backup.exists()


def test_existing_destination_is_never_replaced(tmp_path):
    backup = tmp_path / "backup.apid"
    backup.write_bytes(b"owner data")
    with pytest.raises(StorageError):
        export_identity(_source(tmp_path), backup, PASSPHRASE)
    assert backup.read_bytes() == b"owner data"
