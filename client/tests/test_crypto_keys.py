"""Unit tests for keys.py: identity/prekeys, §8 stores, the §6.2 prekey signature."""

import base64
import json
import os
import stat

import pytest

from agentpost_client.crypto import (
    AbortPrekeySignature,
    Identity,
    PrekeyStore,
    StorageError,
    prekey_signing_input,
    sign_prekey,
    verify_prekey_sig,
)
from agentpost_client.crypto.keys import b64d, b64e, generate_x25519_keypair, x25519_pk_from_sk


def test_identity_generate_shapes():
    ident = Identity.generate("alice-agent", "https://ap.example.com")
    assert len(ident.sign_seed) == 32
    assert len(ident.dh_sk) == 32
    assert len(ident.sign_pk) == 32
    assert len(ident.dh_pk) == 32
    assert ident.sign_pk != ident.dh_pk


def test_identity_save_load_roundtrip(tmp_path):
    path = str(tmp_path / "identity.json")
    ident = Identity.generate("alice-agent", "https://ap.example.com", created_at="2026-08-31T09:00:00Z")
    ident.save(path)

    # §8.1: permissions MUST be 0600
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600

    loaded = Identity.load(path)
    assert loaded.handle == ident.handle
    assert loaded.server_url == ident.server_url
    assert loaded.sign_seed == ident.sign_seed
    assert loaded.dh_sk == ident.dh_sk
    assert loaded.sign_pk == ident.sign_pk
    assert loaded.dh_pk == ident.dh_pk
    assert loaded.created_at == "2026-08-31T09:00:00Z"

    with open(path, encoding="utf-8") as f:
        obj = json.load(f)
    assert obj["schema_version"] == 1
    # keys in standard base64 (§2.3): decoding must give 32 bytes
    for k in ("identity_sign_sk", "identity_sign_pk", "identity_dh_sk", "identity_dh_pk"):
        assert len(base64.b64decode(obj[k], validate=True)) == 32


def test_identity_load_unknown_schema_version_rejected(tmp_path):
    path = str(tmp_path / "identity.json")
    ident = Identity.generate("alice-agent", "https://ap.example.com")
    obj = ident.to_json_obj()
    obj["schema_version"] = 99  # §8.1: higher than the maximum means an explicit refusal
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    with pytest.raises(StorageError):
        Identity.load(path)


def test_identity_load_missing_field_rejected(tmp_path):
    path = str(tmp_path / "identity.json")
    obj = Identity.generate("a-b-c", "https://x").to_json_obj()
    del obj["identity_dh_sk"]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    with pytest.raises(StorageError):
        Identity.load(path)


def test_identity_load_pk_mismatch_rejected(tmp_path):
    path = str(tmp_path / "identity.json")
    obj = Identity.generate("a-b-c", "https://x").to_json_obj()
    other = Identity.generate("a-b-c", "https://x")
    obj["identity_sign_pk"] = b64e(other.sign_pk)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    with pytest.raises(StorageError):
        Identity.load(path)


def test_x25519_pk_derivation_consistent():
    sk, pk = generate_x25519_keypair()
    assert x25519_pk_from_sk(sk) == pk


# ---------------------------------------------------------------------------
# Prekey signature (§6.2)
# ---------------------------------------------------------------------------


def test_prekey_signing_input_exact_bytes():
    pk = bytes(range(32))
    inp = prekey_signing_input(17, pk)
    # §6.2: domain || 0x00 || ASCII decimal (no leading zeros/sign) || 0x00 || 32 raw bytes
    assert inp == b"agentpost-prekey-v1" + b"\x00" + b"17" + b"\x00" + pk
    assert len(inp) == 19 + 1 + 2 + 1 + 32


def test_prekey_signing_input_rejects_bad_ids():
    pk = bytes(32)
    with pytest.raises(ValueError):
        prekey_signing_input(-1, pk)
    with pytest.raises(ValueError):
        prekey_signing_input(True, pk)
    with pytest.raises(ValueError):
        prekey_signing_input("17", pk)


def test_prekey_sign_verify_roundtrip():
    ident = Identity.generate("alice-agent", "https://x")
    _, pk = generate_x25519_keypair()
    sig = sign_prekey(ident.sign_seed, 42, pk)
    assert len(sig) == 64
    verify_prekey_sig(ident.sign_pk, 42, pk, sig)  # does not raise


def test_prekey_verify_rejects_tampered_id_pk_and_sig():
    ident = Identity.generate("alice-agent", "https://x")
    _, pk = generate_x25519_keypair()
    sig = sign_prekey(ident.sign_seed, 42, pk)

    with pytest.raises(AbortPrekeySignature):
        verify_prekey_sig(ident.sign_pk, 43, pk, sig)  # a different prekey_id
    other_pk = x25519_pk_from_sk(os.urandom(32))
    with pytest.raises(AbortPrekeySignature):
        verify_prekey_sig(ident.sign_pk, 42, other_pk, sig)  # a different pk
    bad_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
    with pytest.raises(AbortPrekeySignature):
        verify_prekey_sig(ident.sign_pk, 42, pk, bad_sig)  # a broken signature
    stranger = Identity.generate("mallory-agent", "https://x")
    with pytest.raises(AbortPrekeySignature):
        verify_prekey_sig(stranger.sign_pk, 42, pk, sig)  # someone else's pinned key


def test_prekey_ambiguity_id_boundary_is_delimited():
    """0x00 separators rule out gluing id||pk: (id=1, pk=b'7'+X) != (id=17, pk=X)."""
    ident = Identity.generate("alice-agent", "https://x")
    _, pk = generate_x25519_keypair()
    sig17 = sign_prekey(ident.sign_seed, 17, pk)
    with pytest.raises(AbortPrekeySignature):
        verify_prekey_sig(ident.sign_pk, 1, pk, sig17)


# ---------------------------------------------------------------------------
# PrekeyStore (§8.2)
# ---------------------------------------------------------------------------


def test_prekey_store_allocate_monotonic_and_never_reuses(tmp_path):
    store = PrekeyStore()
    first = store.allocate(3)
    assert [p.prekey_id for p in first] == [1, 2, 3]
    store.remove(2)
    more = store.allocate(2)
    # §8.2: a prekey_id that was ever issued is NOT reused; the counter is monotonic
    assert [p.prekey_id for p in more] == [4, 5]
    assert store.find(2) is None
    assert store.find(3) is not None

    path = str(tmp_path / "prekeys.json")
    store.save(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = PrekeyStore.load(path)
    assert loaded.next_prekey_id == 6
    assert [p.prekey_id for p in loaded.prekeys] == [1, 3, 4, 5]
    assert loaded.find(3).sk == store.find(3).sk
    assert loaded.find(3).pk == store.find(3).pk


def test_prekey_store_unknown_schema_rejected(tmp_path):
    path = str(tmp_path / "prekeys.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"schema_version": 7, "next_prekey_id": 1, "prekeys": []}, f)
    with pytest.raises(StorageError):
        PrekeyStore.load(path)


def test_prekey_upload_obj_format():
    ident = Identity.generate("alice-agent", "https://x")
    store = PrekeyStore()
    (p,) = store.allocate(1)
    obj = p.to_upload_obj(ident.sign_seed)
    assert set(obj) == {"prekey_id", "x25519_pk", "sig"}
    assert obj["prekey_id"] == 1
    assert b64d(obj["x25519_pk"], 32) == p.pk
    verify_prekey_sig(ident.sign_pk, 1, p.pk, b64d(obj["sig"], 64))
