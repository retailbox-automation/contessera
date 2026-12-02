"""send() to a freshly paired partner, before the first check_inbox.

Protocol §14.2 step 6: the inviter (A) does NOT take part in the accept HTTP transaction;
the server puts a system `contact.paired` into A's mailbox, and A learns about the new contact
only on the next check_inbox/GET /v1/messages. If A calls send() right after the partner (B)
accepted the invitation, the contact is not pinned locally yet; this used to produce a bare
`unknown_contact` with no hint about where the contact would come from.

We check: (1) at minimum, the error text points to check_inbox if the contact is still not
found; (2) send itself pulls ONLY the system pairing notifications and retries; envelopes
(enc/ciphertext) are neither read nor acked along the way (a hard guard)."""

from agentpost_client.crypto import Identity
from agentpost_client.crypto.keys import b64e

from apclient_testkit import (
    OUR_HANDLE,
    PEER_HANDLE,
    SERVER_URL,
    FakeTransport,
    envelope_from_peer,
    make_paired_client,
    peer_bundle,
)


def _sys_contact_paired(new: Identity, msg_id: str) -> dict:
    return {
        "v": 1,
        "msg_id": msg_id,
        "thread_id": None,
        "from": "system",
        "to": OUR_HANDLE,
        "sent_at": "2026-08-31T09:00:00Z",
        "sys": {"type": "contact.paired",
                "data": {"handle": new.handle, "ed25519_pk": b64e(new.sign_pk),
                         "x25519_pk": b64e(new.dh_pk),
                         "established_at": "2026-08-31T09:00:00Z"}},
    }


def test_unknown_contact_error_hints_check_inbox(tmp_path):
    # A real stranger: no pin and no pending system message. The error must at
    # LEAST hint at the next step, not a bare "no local pairing".
    client, _transport, _peer = make_paired_client(tmp_path)

    result = client.send("nobody-we-know", {"x": 1})

    out = result["results"][0]
    assert out["error"] == "unknown_contact"
    assert "check_inbox" in out["message"]


def test_send_after_partner_accept_finds_contact_via_pending_system_notice(tmp_path):
    client, transport, _existing_peer = make_paired_client(tmp_path)

    newcomer = Identity.generate("newcomer-agent", SERVER_URL)
    transport.mailbox.append(_sys_contact_paired(newcomer, "0190f7f4-0000-7000-8000-000000000sys"))
    transport.bundles["newcomer-agent"] = peer_bundle(newcomer)

    assert client.contacts.get("newcomer-agent") is None  # not pinned locally yet

    # The contact IS FOUND (not unknown_contact). But a fresh pairing has, by construction,
    # not been verified by a human yet, so 0.1.3 answers with the verification gate rather
    # than sending: first the safety number, then the data.
    blocked = client.send("newcomer-agent", {"hello": "world"})["results"][0]
    assert blocked["error"] == "E_UNVERIFIED_RECIPIENT"
    assert "ap verify newcomer-agent --confirm" in blocked["message"]

    client.verify_contact("newcomer-agent", confirm=True)  # the owner compared the code
    result = client.send("newcomer-agent", {"hello": "world"})

    out = result["results"][0]
    assert "error" not in out, out
    assert out["msg_id"]
    # side effect: the system notification was processed, the contact is now pinned
    pinned = client.contacts.get("newcomer-agent")
    assert pinned is not None and pinned.ed25519_pk == newcomer.sign_pk
    # the system message was taken (acked), not left hanging forever
    assert not any(m.get("msg_id") == "0190f7f4-0000-7000-8000-000000000sys"
                   for m in transport.mailbox)


def test_send_recovery_never_touches_or_acks_real_envelopes(tmp_path):
    """Hard guard: while send() pulls system messages, an envelope (enc) from a
    third agent lying IN THE SAME mailbox is neither read nor acked; it must wait for
    a real check_inbox()."""
    client, transport, _existing_peer = make_paired_client(tmp_path)

    newcomer = Identity.generate("newcomer-agent", SERVER_URL)
    transport.mailbox.append(_sys_contact_paired(newcomer, "0190f7f4-0000-7000-8000-000000000sys"))
    transport.bundles["newcomer-agent"] = peer_bundle(newcomer)

    stranger = Identity.generate("stranger-agent", SERVER_URL)
    decoy_envelope = envelope_from_peer(stranger, client, {"secret": "do-not-touch"},
                                        sender_handle="stranger-agent")
    transport.mailbox.append(decoy_envelope)

    client.send("newcomer-agent", {"hello": "world"})

    # the envelope stayed UNTOUCHED in the mailbox: send has no right to take it
    remaining_ids = {m.get("msg_id") for m in transport.mailbox}
    assert decoy_envelope["msg_id"] in remaining_ids
    assert decoy_envelope["msg_id"] not in transport.acked_ids
    # the stranger's envelope did not surface as a contact or get processed in any other way
    assert client.contacts.get("stranger-agent") is None


def _sys_webhook_disabled(msg_id: str) -> dict:
    return {
        "v": 1,
        "msg_id": msg_id,
        "thread_id": None,
        "from": "system",
        "to": OUR_HANDLE,
        "sent_at": "2026-08-31T09:00:00Z",
        "sys": {"type": "webhook.disabled",
                "data": {"consecutive_failures": 20, "last_attempt_at": "2026-08-31T08:59:00Z"}},
    }


def test_send_recovery_leaves_unrelated_system_notices_untouched(tmp_path):
    """Recovery used to walk ALL system records and ack each one, including those unrelated
    to the handle being paired (e.g. webhook.disabled, §16.4): such a notification silently
    vanished from the mailbox on a failed send() to an unknown/mistyped handle, although
    protocol §14.3 requires passing it to the owner as is. Recovery must touch/ack ONLY
    contact.paired FOR THIS handle; everything else stays in the mailbox for a real check_inbox()."""
    client, transport, _existing_peer = make_paired_client(tmp_path)

    transport.mailbox.append(_sys_webhook_disabled("0190f7f4-0000-7000-8000-0000000000wh"))

    # send to a handle that will never exist: recovery finds no contact.paired,
    # but has no right to sweep webhook.disabled off the table along the way
    result = client.send("nobody-we-know", {"x": 1})
    assert result["results"][0]["error"] == "unknown_contact"

    remaining_ids = {m.get("msg_id") for m in transport.mailbox}
    assert "0190f7f4-0000-7000-8000-0000000000wh" in remaining_ids
    assert "0190f7f4-0000-7000-8000-0000000000wh" not in transport.acked_ids

    # a real check_inbox() still sees the notification and surfaces it correctly
    inbox = client.check_inbox()
    assert len(inbox["system"]) == 1
    assert inbox["system"][0]["sys_type"] == "webhook.disabled"


def test_send_recovery_leaves_contact_paired_for_other_handle_untouched(tmp_path):
    """Recovery looks for contact.paired for EXACTLY the handle passed to send(): a
    pairing of ANOTHER contact that happens to be in the same mailbox is neither touched nor
    acked on this path (it stays for a real check_inbox())."""
    client, transport, _existing_peer = make_paired_client(tmp_path)

    other = Identity.generate("someone-else-entirely", SERVER_URL)
    transport.mailbox.append(_sys_contact_paired(other, "0190f7f4-0000-7000-8000-0000000000oe"))

    result = client.send("nobody-we-know", {"x": 1})
    assert result["results"][0]["error"] == "unknown_contact"

    remaining_ids = {m.get("msg_id") for m in transport.mailbox}
    assert "0190f7f4-0000-7000-8000-0000000000oe" in remaining_ids
    assert client.contacts.get("someone-else-entirely") is None


def test_send_still_fails_clearly_when_no_pending_notice_exists(tmp_path):
    # An empty mailbox: recovery finds nothing, the error stays clear.
    client, transport, _existing_peer = make_paired_client(tmp_path)
    assert transport.mailbox == []

    result = client.send("nobody-ever-invited", {"x": 1})

    out = result["results"][0]
    assert out["error"] == "unknown_contact"
    assert "check_inbox" in out["message"]
