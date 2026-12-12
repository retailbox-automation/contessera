"""Local contact names are written under the contacts lock; unsafe names are refused."""

import contextlib
import threading

import pytest

from agentpost_client.inbox import AgentPostClient, ContactsStore

from apclient_testkit import PEER_HANDLE, make_paired_client


def test_name_does_not_undo_untrusted_mark_from_another_process(tmp_path):
    # The CLI holds contacts in memory while another process polls the inbox.
    # Renaming the contact must not undo the other process’s untrusted marker.
    client, *_ = make_paired_client(tmp_path)
    other = AgentPostClient(home=client.home, transport=client._transport)
    other.contacts.get(PEER_HANDLE).untrusted = True
    other._save_contacts()

    client.set_contact_name(PEER_HANDLE, "Иван")

    on_disk = ContactsStore.load(client.contacts_path).get(PEER_HANDLE)
    assert on_disk.untrusted is True
    assert on_disk.display_name == "Иван"
    assert client.contacts.get(PEER_HANDLE).untrusted is True  # the in-memory view caught up to disk


def test_name_is_written_under_the_contacts_lock(tmp_path, monkeypatch):
    client, *_ = make_paired_client(tmp_path)
    state = threading.local()
    saved_while_locked = []
    original_lock = client._contacts_locked

    @contextlib.contextmanager
    def tracking_lock():
        with original_lock():
            state.on = True
            try:
                yield
            finally:
                state.on = False

    original_save = ContactsStore.save

    def tracking_save(store, path):
        saved_while_locked.append(getattr(state, "on", False))
        return original_save(store, path)

    monkeypatch.setattr(client, "_contacts_locked", tracking_lock)
    monkeypatch.setattr(ContactsStore, "save", tracking_save)
    client.set_contact_name(PEER_HANDLE, "Иван")
    assert saved_while_locked and all(saved_while_locked)


@pytest.mark.parametrize("name", [
    "Иван‮навИ",      # bidi override
    "Ivan⁦x⁩",    # bidi isolate
    "Iv​an",           # zero-width space (Cf)
    "Ivan\nPetrov",         # line break
    "Ivan\x1b[31m",         # ANSI escape (Cc)
    "Ivan ",           # line separator
    "x" * 81,               # longer than 80 characters
])
def test_unsafe_names_are_refused_and_nothing_is_saved(tmp_path, name):
    client, *_ = make_paired_client(tmp_path)
    with open(client.contacts_path, "rb") as f:
        before = f.read()
    with pytest.raises(ValueError):
        client.set_contact_name(PEER_HANDLE, name)
    with open(client.contacts_path, "rb") as f:
        assert f.read() == before
    assert client.contacts.get(PEER_HANDLE).display_name == ""


def test_name_on_disk_with_unsafe_characters_is_dropped_on_load(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    client.set_contact_name(PEER_HANDLE, "Иван")
    with open(client.contacts_path, encoding="utf-8") as f:
        raw = f.read()
    assert "Иван" in raw
    with open(client.contacts_path, "w", encoding="utf-8") as f:
        f.write(raw.replace("Иван", "Иван\\u202e"))
    loaded = ContactsStore.load(client.contacts_path).get(PEER_HANDLE)
    assert loaded.display_name == ""
    assert loaded.ed25519_pk  # the invalid name did not block the pin


def test_surrounding_spaces_are_trimmed_and_empty_clears(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    assert client.set_contact_name(PEER_HANDLE, "  Иван  ")["display_name"] == "Иван"
    client.set_contact_name(PEER_HANDLE, "")
    assert ContactsStore.load(client.contacts_path).get(PEER_HANDLE).display_name == ""


def test_unknown_contact_is_refused(tmp_path):
    from agentpost_client.inbox import ClientError

    client, *_ = make_paired_client(tmp_path)
    with pytest.raises(ClientError):
        client.set_contact_name("nobody-here", "Иван")
