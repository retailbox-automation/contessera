"""Lost letters when several processes share one home or a failure comes after the ack."""

import json
import os
import time

import pytest

from agentpost_client.crypto import PrekeyStore
from agentpost_client.crypto.keys import b64e
from agentpost_client.crypto.signing import sign_envelope
from agentpost_client.inbox import AgentPostClient, ClientError, HomeLocked

from agentpost_client.transport.http import TransportFailure

from apclient_testkit import PEER_HANDLE, envelope_from_peer, make_paired_client


@pytest.fixture
def two(tmp_path):
    """Two processes on one home: a is long-lived, b was started next to it."""
    a, transport, peer = make_paired_client(tmp_path)
    return a, AgentPostClient(home=a.home, transport=transport), transport, peer


def test_key_of_a_letter_read_by_another_process_after_our_page_is_kept(two):
    """a got an empty page; meanwhile b read a new letter without acknowledging it."""
    a, b, transport, peer = two
    env = envelope_from_peer(peer, b, {"x": 1})
    real, state = transport.get_messages, {"raced": False}

    def racing(**kw):
        page = real(**kw)
        if not state["raced"]:
            state["raced"] = True
            transport.mailbox.append(env)
            assert b.check_inbox(ack=False)["messages"][0]["data"] == {"x": 1}
        return page

    transport.get_messages = racing
    a.check_inbox()
    again = AgentPostClient(home=a.home, transport=transport).check_inbox()
    assert [m["data"] for m in again["messages"]] == [{"x": 1}] and not transport.rejected


def test_key_of_a_letter_gone_from_the_server_is_released(two):
    a, _b, transport, peer = two
    env = envelope_from_peer(peer, a, {"x": 1})
    transport.mailbox.append(env)
    a.check_inbox(ack=False)
    assert a.prekeys.retained()
    transport.mailbox.clear()
    a.check_inbox()
    assert not PrekeyStore.load(a.prekeys_path).retained()


def test_an_old_client_rewriting_its_snapshot_does_not_erase_our_batch(two):
    """0.1.13 next to us: writes prekeys.json from memory and does not know the other batch."""
    a, _b, transport, peer = two
    old = json.load(open(a.prekeys_path, encoding="utf-8"))
    a.rotate_prekeys(4)
    ours = {p["prekey_id"] for p in transport.uploaded_prekeys}
    for next_id in (old["next_prekey_id"], a.prekeys.next_prekey_id):  # and when its counter caught up
        old["next_prekey_id"] = next_id
        json.dump(old, open(a.prekeys_path, "w", encoding="utf-8"))
        a._save_prekeys()
        assert ours <= {p.prekey_id for p in PrekeyStore.load(a.prekeys_path).prekeys}
    a.prekeys.prekeys.reverse()
    transport.mailbox.append(envelope_from_peer(peer, a, {"x": 1}))
    assert a.check_inbox()["messages"][0]["data"] == {"x": 1}


def test_key_spent_by_another_process_does_not_come_back(two):
    a, b, transport, peer = two
    transport.mailbox.append(envelope_from_peer(peer, b, {"x": 1}))
    spent = b.prekeys.prekeys[0].prekey_id
    b.check_inbox()
    a._save_prekeys()
    assert PrekeyStore.load(a.prekeys_path).find(spent) is None and a.prekeys.find(spent) is None


def test_handled_journal_keeps_records_of_both_processes(two):
    a, b, _t, _p = two
    a._handled()
    ids = [f"01900000-0000-7000-8000-{n:012d}" for n in (1, 2)]
    b._remember_handled([ids[0]], [101])
    a._remember_handled([ids[1]], [102])
    obj = json.load(open(a.handled_path, encoding="utf-8"))
    assert set(obj["msg_ids"]) == set(ids) and set(obj["spent_prekey_ids"]) == {101, 102}


@pytest.mark.parametrize("step", ["_save_prekeys", "_remember_handled", "_reject_unrecoverable",
                                  "_refill_prekeys_if_low"])
@pytest.mark.parametrize("error", [HomeLocked("prekeys.lock", 30), OSError("disk"), ValueError("html")],
                         ids=lambda e: type(e).__name__)
def test_failure_after_the_ack_does_not_lose_the_letters(two, monkeypatch, step, error):
    a, _b, transport, peer = two
    transport.mailbox += [envelope_from_peer(peer, a, {"n": 1})]
    real_ack = transport.ack

    def ack(ids):
        out = real_ack(ids)
        monkeypatch.setattr(a, step, lambda *_a, **_k: (_ for _ in ()).throw(error))
        return out

    transport.ack = ack
    out = a.check_inbox()
    assert [m["data"] for m in out["messages"]] == [{"n": 1}] and out["acked"]
    assert {"rejected_on_server", "held", "notices"} <= set(out)
    assert any("home_locked" in w or type(error).__name__ in w for w in out["warnings"])


def test_garbage_instead_of_the_ack_answer_does_not_lose_the_letters(two):
    a, _b, transport, peer = two
    transport.mailbox += [envelope_from_peer(peer, a, {"n": 1})]
    transport.ack = lambda _ids: (_ for _ in ()).throw(json.JSONDecodeError("html", "<html>", 0))
    out = a.check_inbox()
    assert [m["data"] for m in out["messages"]] == [{"n": 1}] and out["acked"] == []


def test_locked_home_before_the_ack_still_stops_the_call(two, monkeypatch):
    """Before the ack nothing can be lost: the letters stay on the server, the owner sees the reason."""
    a, _b, transport, peer = two
    transport.mailbox += [envelope_from_peer(peer, a, {"n": 1})]
    monkeypatch.setattr(a, "_save_contacts", lambda: (_ for _ in ()).throw(HomeLocked("c", 30)))
    with pytest.raises(HomeLocked):
        a.check_inbox()
    assert transport.acked_ids == []


@pytest.mark.parametrize("size", [0, 1, 15, 16])
def test_short_ciphertext_is_a_regular_refusal(two, size):
    a, _b, transport, peer = two
    bad = envelope_from_peer(peer, a, {"n": 0})
    del bad["sig"]
    bad["ciphertext"] = b64e(b"\x00" * size)
    bad["sig"] = sign_envelope(peer.sign_seed, bad)
    transport.mailbox += [bad]
    out = a.check_inbox()
    assert [r["code"] for r in out["rejected"]] == ["REJECTED_DECRYPTION_FAILED"], out
    assert transport.rejected and not out["held"]


@pytest.mark.parametrize("count", [0, 51, -1, "5", True])
def test_rotate_refuses_a_count_the_server_never_accepts(two, count):
    """After a lost reply such a batch would be resent forever and would block the refill."""
    a, _b, transport, _p = two
    before = a.prekeys.next_prekey_id
    with pytest.raises(ClientError) as exc:
        a.rotate_prekeys(count)
    assert exc.value.code == "invalid_count"
    assert a.prekeys.next_prekey_id == before and not transport.uploaded_prekeys


def test_too_deep_data_is_refused_before_sending(two):
    """The recipient rejects such a letter (§12 step 6), so the sender must learn at once."""
    a, _b, transport, _p = two

    def nested(levels):
        value = "x"
        for _ in range(levels):
            value = [value]
        return value

    from agentpost_client.crypto.envelope import build_plaintext
    build_plaintext("application/json", "message.v1", nested(511))
    with pytest.raises(ValueError, match="512"):
        build_plaintext("application/json", "message.v1", nested(512))


def test_refill_blocked_by_another_process_is_named(two):
    a, _b, transport, _p = two
    transport.prekeys_remaining = 1
    started = time.monotonic()
    with a._file_locked("prekeys-upload.lock"):
        out = a.check_inbox()
    assert time.monotonic() - started < 15 and "prekeys_refill" not in out
    assert any("another process" in w for w in out["warnings"])


def test_status_names_keys_the_server_holds_without_our_half(two):
    a, _b, transport, _p = two
    transport.uploaded_prekeys = [{"prekey_id": n} for n in range(1, len(a.prekeys.available()) + 1)]
    assert "prekeys_without_private_half" not in a.status()
    transport.uploaded_prekeys += [{"prekey_id": n} for n in range(900, 947)]
    assert a.status()["prekeys_without_private_half"] == 47


def test_many_unanswered_keys_are_resent_in_batches_the_server_accepts(two):
    """A neighbour may put a refused batch back on disk; the server takes at most 50 at a time."""
    a, _b, transport, _p = two
    for p in a.prekeys.allocate(120):
        p.unconfirmed = True
    a._save_prekeys()
    sizes, real = [], transport.upload_prekeys

    def upload(prekeys):
        sizes.append(len(prekeys))
        return real(prekeys)

    transport.upload_prekeys = upload
    for _ in range(3):
        a.rotate_prekeys()
    assert sizes == [50, 50, 20] and not PrekeyStore.load(a.prekeys_path).unconfirmed()


def test_status_of_a_long_lived_process_counts_keys_uploaded_next_to_it(two):
    a, b, transport, _p = two
    transport.uploaded_prekeys = [{"prekey_id": p.prekey_id} for p in a.prekeys.prekeys]
    b.rotate_prekeys(4)
    assert "prekeys_without_private_half" not in a.status()


def test_spent_key_brought_back_by_an_old_client_stays_dead(two):
    a, _b, transport, peer = two
    old = json.load(open(a.prekeys_path, encoding="utf-8"))
    env = envelope_from_peer(peer, a, {"x": 1})
    transport.mailbox.append(env)
    assert a.check_inbox()["messages"]
    json.dump(old, open(a.prekeys_path, "w", encoding="utf-8"))  # 0.1.13 restored its snapshot
    transport.mailbox.append(env)  # and the server delivered the letter a second time
    assert a.check_inbox()["messages"] == []
    fresh = AgentPostClient(home=a.home, transport=transport)
    transport.mailbox.append(env)
    assert fresh.check_inbox()["messages"] == []


@pytest.mark.parametrize("error,advice", [(OSError(28, "No space left"), False),
                                          (TransportFailure("GET /x: ReadTimeout"), False),
                                          (KeyError("x"), True)], ids=["disk", "network", "content"])
def test_reject_is_advised_only_when_the_letter_itself_is_to_blame(two, monkeypatch, error, advice):
    a, _b, transport, peer = two
    transport.mailbox.append(envelope_from_peer(peer, a, {"x": 1}))
    monkeypatch.setattr(a, "_receive", lambda poll, letters: (
        next(letters, None) and (_ for _ in ()).throw(error)))
    out = a.check_inbox()
    text = " ".join(out["warnings"])
    assert out["held"] and ("ap reject" in text) is advice and transport.rejected == []


def test_message_the_peer_would_refuse_is_a_named_error_and_costs_no_key(two):
    a, _b, transport, _p = two
    deep = "x"
    for _ in range(600):
        deep = [deep]
    transport.get_bundle = lambda _h: pytest.fail("a one-time key of the peer was wasted")
    out = a.send(PEER_HANDLE, deep)["results"][0]
    assert out["error"] == "E_INVALID_MESSAGE" and "512" in out["message"]


def test_new_identity_in_the_old_directory_keeps_its_keys(tmp_path):
    """Started over: *.json removed, the journal stayed. Key numbers start from 1 again."""
    a, transport, peer = make_paired_client(tmp_path)
    for n in range(3):
        transport.mailbox.append(envelope_from_peer(peer, a, {"n": n}))
        assert a.check_inbox()["messages"]
    old_ids = json.load(open(a.handled_path, encoding="utf-8"))["spent_prekey_ids"]
    a.prekeys = PrekeyStore()  # a new identity: different keys under the same numbers
    a._prekeys_base = {}
    os.unlink(a.prekeys_path)
    a.prekeys.allocate(5)
    a._save_prekeys()
    assert set(old_ids) & {p.prekey_id for p in a.prekeys.prekeys}
    fresh = AgentPostClient(home=a.home, transport=transport)
    fresh.prekeys.prekeys.sort(key=lambda p: p.prekey_id)
    assert len(fresh.prekeys.prekeys) == 5
    transport.mailbox.append(envelope_from_peer(peer, fresh, {"n": 9}))
    assert [m["data"] for m in fresh.check_inbox()["messages"]] == [{"n": 9}]
    assert transport.rejected == []


def test_journal_of_spent_keys_is_bounded_and_survives_garbage(two, monkeypatch):
    a, _b, _t, _p = two
    monkeypatch.setattr("agentpost_client.inbox.HANDLED_JOURNAL_MAX", 3)
    for n in range(5):
        a._remember_handled([], [900 + n], [f"key-{n}"])
    assert json.load(open(a.handled_path, encoding="utf-8"))["spent_keys"] == ["key-2", "key-3", "key-4"]
    for garbage in ('{"spent_keys": 5}', '{"spent_keys": [1, null]}', "[]", "<html>", "[" * 100000):
        with open(a.handled_path, "w", encoding="utf-8") as f:
            f.write(garbage)
        again = AgentPostClient(home=a.home)
        assert again.prekeys.available() and again._handled() == ([], [])
