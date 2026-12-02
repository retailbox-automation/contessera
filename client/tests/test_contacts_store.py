"""One canonical contact store (agentpost_client.inbox.ContactsStore).

There used to be TWO independent stores, both writing ~/.agentpost/contacts.json with
DIFFERENT schemas (store.ContactStore: pinned_at/last_seen, b64 strings; inbox.ContactsStore:
established_at/last_activity_at, raw bytes + pending_* for re-pin). The MCP/CLI working path
goes only through inbox.ContactsStore, so that one is the canonical store.

This file covers: (1) a direct unit check of persisting the canonical store (previously only
the since-removed store.ContactStore had one), (2) reading a file written with the OLD
store.ContactStore schema, (3) reading a file in the store's own (already canonical) schema,
including the pending_* re-pin fields.
"""

import base64
import json
import os
import stat

import pytest

from agentpost_client.crypto.errors import StorageError
from agentpost_client.inbox import Contact, ContactsStore


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


ED_A = bytes(range(32))
X_A = bytes(range(32, 64))
ED_B = bytes(range(64, 96))
X_B = bytes(range(96, 128))


# ---------------------------------------------------------------------------
# Persisting the canonical store (save/load); previously had no direct unit test
# ---------------------------------------------------------------------------


def test_pin_and_roundtrip(tmp_path):
    path = tmp_path / "contacts.json"
    store = ContactsStore()
    store.pin("acme-main", ED_A, X_A, established_at="2026-08-31T09:00:00Z")
    store.save(str(path))

    loaded = ContactsStore.load(str(path))
    got = loaded.get("acme-main")
    assert got == Contact(
        handle="acme-main", ed25519_pk=ED_A, x25519_pk=X_A,
        established_at="2026-08-31T09:00:00Z",
    )


def test_verified_untrusted_and_pending_fields_roundtrip(tmp_path):
    path = tmp_path / "contacts.json"
    store = ContactsStore()
    c = store.pin("acme-main", ED_A, X_A, established_at="2026-08-31T09:00:00Z")
    c.verified = True
    c.last_activity_at = "2026-08-31T10:00:00Z"
    c.pending_ed25519_pk = ED_B
    c.pending_x25519_pk = X_B
    c.pending_established_at = "2026-08-31T11:00:00Z"
    store.save(str(path))

    loaded = ContactsStore.load(str(path))
    got = loaded.get("acme-main")
    assert got.verified is True
    assert got.last_activity_at == "2026-08-31T10:00:00Z"
    assert got.pending_ed25519_pk == ED_B
    assert got.pending_x25519_pk == X_B
    assert got.pending_established_at == "2026-08-31T11:00:00Z"


def test_untrusted_roundtrips(tmp_path):
    path = tmp_path / "contacts.json"
    store = ContactsStore()
    c = store.pin("acme-main", ED_A, X_A)
    c.untrusted = True
    store.save(str(path))
    assert ContactsStore.load(str(path)).get("acme-main").untrusted is True


def test_unknown_schema_version_rejected(tmp_path):
    path = tmp_path / "contacts.json"
    path.write_text(json.dumps({"schema_version": 99, "contacts": []}))
    with pytest.raises(StorageError, match="schema_version"):
        ContactsStore.load(str(path))


def test_atomic_write_0600_no_tmp_left(tmp_path):
    path = tmp_path / "contacts.json"
    store = ContactsStore()
    store.pin("acme-main", ED_A, X_A)
    store.save(str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not (tmp_path / "contacts.json.tmp").exists()


# ---------------------------------------------------------------------------
# Compatibility: a file written with the OLD store.ContactStore schema (pinned_at/
# last_seen, no pending_*) must load into the canonical store without losing contacts or
# pin state.
# ---------------------------------------------------------------------------


def _legacy_store_contactstore_file(**overrides) -> dict:
    rec = {
        "handle": "acme-main",
        "ed25519_pk": b64(ED_A),
        "x25519_pk": b64(X_A),
        "verified": True,
        "untrusted": False,
        "pinned_at": "2026-08-30T09:00:00Z",
        "last_seen": "2026-08-30T10:00:00Z",
    }
    rec.update(overrides)
    return {"schema_version": 1, "contacts": [rec]}


def test_loads_legacy_store_contactstore_schema_keys_and_verified_preserved(tmp_path):
    path = tmp_path / "contacts.json"
    path.write_text(json.dumps(_legacy_store_contactstore_file()))

    loaded = ContactsStore.load(str(path))
    got = loaded.get("acme-main")
    assert got is not None
    assert got.ed25519_pk == ED_A
    assert got.x25519_pk == X_A
    assert got.verified is True
    assert got.untrusted is False


def test_loads_legacy_store_contactstore_schema_timestamps_migrated(tmp_path):
    """pinned_at/last_seen (old schema) must not silently turn into '': they are part of
    the pin state too (when the contact was pinned / when it was last seen)."""
    path = tmp_path / "contacts.json"
    path.write_text(json.dumps(_legacy_store_contactstore_file()))

    got = ContactsStore.load(str(path)).get("acme-main")
    assert got.established_at == "2026-08-30T09:00:00Z"
    assert got.last_activity_at == "2026-08-30T10:00:00Z"


def test_loads_legacy_untrusted_contact(tmp_path):
    path = tmp_path / "contacts.json"
    path.write_text(json.dumps(_legacy_store_contactstore_file(
        verified=False, untrusted=True,
    )))
    got = ContactsStore.load(str(path)).get("acme-main")
    assert got.untrusted is True
    assert got.verified is False


def test_loads_legacy_file_with_multiple_contacts(tmp_path):
    path = tmp_path / "contacts.json"
    rec_a = _legacy_store_contactstore_file()["contacts"][0]
    rec_b = {
        "handle": "peer-two",
        "ed25519_pk": b64(ED_B),
        "x25519_pk": b64(X_B),
        "verified": False,
        "untrusted": False,
        "pinned_at": "2026-08-29T00:00:00Z",
        "last_seen": "",
    }
    path.write_text(json.dumps({"schema_version": 1, "contacts": [rec_a, rec_b]}))

    loaded = ContactsStore.load(str(path))
    assert set(loaded.contacts.keys()) == {"acme-main", "peer-two"}
    assert loaded.get("peer-two").ed25519_pk == ED_B


# ---------------------------------------------------------------------------
# Compatibility: a file in the inbox.ContactsStore schema (canonical; it already looked like
# this before the merge) keeps loading as before, including a deferred pending_* re-pin
# (§14.4).
# ---------------------------------------------------------------------------


def _current_inbox_contactsstore_file() -> dict:
    return {
        "schema_version": 1,
        "contacts": [{
            "handle": "acme-main",
            "ed25519_pk": b64(ED_A),
            "x25519_pk": b64(X_A),
            "verified": True,
            "untrusted": False,
            "established_at": "2026-08-30T09:00:00Z",
            "last_activity_at": "2026-08-30T10:00:00Z",
            "pending_ed25519_pk": b64(ED_B),
            "pending_x25519_pk": b64(X_B),
            "pending_established_at": "2026-08-31T00:00:00Z",
        }],
    }


def test_loads_current_inbox_contactsstore_schema_including_pending_repin(tmp_path):
    path = tmp_path / "contacts.json"
    path.write_text(json.dumps(_current_inbox_contactsstore_file()))

    got = ContactsStore.load(str(path)).get("acme-main")
    assert got.ed25519_pk == ED_A
    assert got.x25519_pk == X_A
    assert got.verified is True
    assert got.established_at == "2026-08-30T09:00:00Z"
    assert got.last_activity_at == "2026-08-30T10:00:00Z"
    assert got.pending_ed25519_pk == ED_B
    assert got.pending_x25519_pk == X_B
    assert got.pending_established_at == "2026-08-31T00:00:00Z"


# ---------------------------------------------------------------------------
# One store: the old duplicate (agentpost_client.store.ContactStore) was removed, rather than
# silently living on next to the canonical one.
# ---------------------------------------------------------------------------


def test_store_module_no_longer_exports_a_second_contact_store():
    import agentpost_client.store as store_module

    assert not hasattr(store_module, "ContactStore")
    assert not hasattr(store_module, "IdentityKeyMismatch")
