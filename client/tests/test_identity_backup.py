import base64
import stat

import pytest

from agentpost_client.crypto.errors import StorageError
from agentpost_client.crypto.keys import Identity, PrekeyStore
from agentpost_client.identity_backup import export_identity, import_identity


def test_encrypted_backup_preserves_identity_and_prekey_counter(tmp_path):
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    identity = Identity.generate("test-backup", "https://backup.test")
    identity.save(str(source / "identity.json"))
    prekeys = PrekeyStore()
    prekeys.allocate(2)
    prekeys.save(str(source / "prekeys.json"))
    backup = tmp_path / "backup.apid"
    dest = tmp_path / "restored"
    passphrase = "a synthetic passphrase not from a real user"

    export_identity(source, backup, passphrase)
    encrypted = backup.read_bytes()
    assert base64.b64encode(identity.sign_seed) not in encrypted
    assert identity.sign_seed not in encrypted
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    with pytest.raises(StorageError):
        import_identity(backup, dest, "wrong passphrase")
    assert not dest.exists()

    import_identity(backup, dest, passphrase)
    assert Identity.load(str(dest / "identity.json")).sign_pk == identity.sign_pk
    assert Identity.load(str(dest / "identity.json")).dh_pk == identity.dh_pk
    assert PrekeyStore.load(str(dest / "prekeys.json")).next_prekey_id == 3
    with pytest.raises(StorageError):
        import_identity(backup, dest, passphrase)
    with pytest.raises(StorageError):
        export_identity(source, backup, passphrase)
    assert backup.read_bytes() == encrypted
