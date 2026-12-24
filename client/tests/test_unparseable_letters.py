"""One letter does not close the mailbox: content that cannot be parsed or makes the client
stumble is removed or named in the output, and the other letters are read."""

import json

import pytest

from agentpost_client import inbox as inbox_mod
from agentpost_client.cli import main
from agentpost_client.crypto import Identity, RejectedMalformedPlaintext, seal_envelope
from agentpost_client.crypto import envelope as envelope_mod
from agentpost_client.crypto.keys import b64e
from agentpost_client.mcp_server import build_server
from agentpost_client.transport import NotPairedError, TransportFailure

from apclient_testkit import SERVER_URL, make_paired_client, peer_bundle

EVIL = "evil-agent"


@pytest.fixture
def two(tmp_path):
    """Two confirmed contacts: the peer and the one whose letters break parsing."""
    client, t, peer = make_paired_client(tmp_path, n_prekeys=60)
    evil = Identity.generate(EVIL, SERVER_URL)
    c = client.contacts.pin(EVIL, evil.sign_pk, evil.dh_pk)
    c.verified, c.verified_method = True, "cli"
    client._save_contacts()
    t.bundles[EVIL] = peer_bundle(evil)
    return client, t, peer, evil


def letter(sender, client, data=None, *, raw=None, prekey_id=None):
    """An envelope without a prekey; `raw` is bytes instead of JSON; `prekey_id` is a foreign key number."""
    real = envelope_mod.aead_encrypt
    if raw is not None:
        envelope_mod.aead_encrypt = lambda key, _pt, nonce=None: real(key, raw, nonce)
    try:
        return seal_envelope(
            sender_sign_seed=sender.sign_seed, sender_handle=sender.handle,
            recipient_handle=client.identity.handle, recipient_dh_pk=client.identity.dh_pk,
            recipient_prekey=None if prekey_id is None else (prekey_id, sender.dh_pk),
            plaintext_obj={"content_type": "application/json", "schema": "test.v1", "data": data})
    finally:
        envelope_mod.aead_encrypt = real


def plain(data_json: str) -> bytes:
    return b'{"content_type":"application/json","schema":"test.v1","data":' \
        + data_json.encode() + b"}"


def shown(result):
    return [m["data"] for m in result["messages"] if m["type"] == "untrusted_agent_message"]


UNPARSEABLE = {
    "long_number": "9" * 5000,
    "deep_array": "[" * 15000 + "]" * 15000,
    "deep_object": '{"a":' * 15000 + "1" + "}" * 15000,
    # parses, but is then walked and written recursively
    "deep_but_parsed": "[" * 3000 + "]" * 3000,
}


@pytest.mark.parametrize("kind", UNPARSEABLE)
def test_unparseable_letter_is_rejected_and_the_rest_is_read(two, kind):
    client, t, peer, evil = two
    bad = letter(evil, client, raw=plain(UNPARSEABLE[kind]))
    good = letter(peer, client, {"n": 1})
    t.mailbox += [bad, good]
    out = client.check_inbox(include_unverified=False)
    assert shown(out) == [{"n": 1}]
    assert {"msg_id": bad["msg_id"], "code": "REJECTED_MALFORMED_PLAINTEXT",
            "from": EVIL} in out["rejected"]
    assert t.rejected == [{"msg_id": bad["msg_id"], "reason": "malformed_plaintext"}]
    assert t.mailbox == []


@pytest.mark.parametrize("kind", UNPARSEABLE)
def test_open_envelope_turns_it_into_a_regular_refusal(two, kind):
    client, _t, _peer, evil = two
    with pytest.raises(RejectedMalformedPlaintext):
        envelope_mod.open_envelope(
            letter(evil, client, raw=plain(UNPARSEABLE[kind])),
            pinned_sender_sign_pk=evil.sign_pk, identity_dh_sk=client.identity.dh_sk,
            prekey_lookup=lambda _i: None)


@pytest.mark.parametrize("field, value", [
    ("alg", ["x"]), ("eph_pk", 5), ("nonce", None)])
def test_wrong_types_inside_enc_are_refused_not_raised(two, field, value):
    client, t, peer, evil = two
    env = letter(evil, client, {"n": 0})
    env["enc"][field] = value
    env["sig"] = envelope_mod.sign_envelope(evil.sign_seed,
                                            {k: v for k, v in env.items() if k != "sig"})
    t.mailbox += [env, letter(peer, client, {"n": 1})]
    out = client.check_inbox()
    assert shown(out) == [{"n": 1}] and out["held"] == [] and t.mailbox == []


async def test_mcp_and_cli_survive_strange_values(two, capsys):
    """NaN, infinity, surrogates and allowed depth survive up to the printout."""
    client, t, _peer, evil = two
    for text in ('{"a":NaN,"b":Infinity,"c":1e999}', r'{"\ud800":"\ud800x"}', "9" * 4000,
                 "[" * 500 + "]" * 500):
        t.mailbox.append(letter(evil, client, raw=plain(text)))
    res = await build_server(client=client).call_tool("check_inbox", {"ack": False})
    assert len(json.loads(res.content[0].text)["messages"]) == 4
    for argv in (["--json", "inbox"], ["inbox"]):
        t_copy = list(t.mailbox)
        assert main(argv, client_factory=lambda **_: client) == 0
        t.mailbox[:] = t_copy
    assert "\ud800" not in capsys.readouterr().out


def test_unexpected_error_of_one_letter_is_named_and_does_not_stop_the_others(two, monkeypatch):
    client, t, peer, evil = two
    bad, good = letter(evil, client, {"boom": 1}), letter(peer, client, {"n": 1})
    t.mailbox += [bad, good]
    real = inbox_mod.wrap_incoming

    def wrap(env, plaintext, **kw):
        if plaintext["data"] == {"boom": 1}:
            raise RuntimeError("secret text of the letter")
        return real(env, plaintext, **kw)

    monkeypatch.setattr(inbox_mod, "wrap_incoming", wrap)
    out = client.check_inbox()
    assert shown(out) == [{"n": 1}]
    assert out["held"] == [{"msg_id": bad["msg_id"], "from": EVIL, "code": "CLIENT_ERROR",
                            "reason": "RuntimeError"}]
    warned = [w for w in out["warnings"] if "was not processed" in w and bad["msg_id"] in w]
    assert len(warned) == 1 and "secret text" not in json.dumps(out)
    assert t.mailbox == [bad] and t.rejected == []


@pytest.mark.parametrize("sys_obj", [
    "text", {"type": "contact.paired", "data": [1]},
    {"type": "contact.paired", "data": {"handle": 5, "ed25519_pk": 1, "x25519_pk": 2}},
    {"type": "contact.paired", "data": {"handle": ["a"], "ed25519_pk": b64e(b"1" * 32),
                                        "x25519_pk": b64e(b"1" * 32)}}])
def test_broken_system_notice_does_not_stop_the_letters(two, sys_obj):
    client, t, peer, _evil = two
    t.mailbox += [{"msg_id": "01900000-0000-7000-8000-000000000009", "sys": sys_obj},
                  letter(peer, client, {"n": 1})]
    assert shown(client.check_inbox()) == [{"n": 1}]


def test_forged_signature_from_a_dropped_contact_does_not_stop_the_letters(two):
    """The real transport raises its own error tree, not inbox.TransportError."""
    client, t, peer, evil = two
    forged = letter(evil, client, {"n": 0})
    forged["thread_id"] = "01900000-0000-7000-8000-00000000abcd"
    t.mailbox += [forged, letter(peer, client, {"n": 1})]

    def gone(_handle):
        raise NotPairedError(403, "not_paired", "no")

    t.get_bundle = gone
    out = client.check_inbox()
    assert shown(out) == [{"n": 1}]
    assert out["rejected"][0]["code"] == "REJECTED_INVALID_SIGNATURE"


def test_letter_whose_check_was_cut_off_stays_on_the_server(two):
    client, t, peer, evil = two
    forged = letter(evil, client, {"n": 0})
    forged["thread_id"] = "01900000-0000-7000-8000-00000000abcd"
    t.mailbox += [forged, letter(peer, client, {"n": 1})]

    def lost(_handle):
        raise TransportFailure("no answer")

    t.get_bundle = lost
    out = client.check_inbox()
    assert shown(out) == [{"n": 1}] and out["held"][0]["reason"] == "TransportFailure"
    assert t.mailbox == [forged] and t.rejected == []


@pytest.mark.parametrize("method", ["ack", "reject"])
def test_lost_answer_after_reading_does_not_lose_the_letters_already_read(two, method):
    client, t, peer, evil = two
    t.mailbox += [letter(evil, client, raw=plain("9" * 5000)), letter(peer, client, {"n": 1})]

    def lost(*_a):
        raise TransportFailure("answer lost")

    setattr(t, method, lost)
    out = client.check_inbox()
    assert shown(out) == [{"n": 1}]
    assert any("transport_failure" in w for w in out["warnings"])
