"""0.1.8: refilling the one-time prekey pool from X-Prekeys-Remaining (§6).

Before 0.1.8 the transport read the header, but the refill callback was not wired into the
production path: the pool from `register` ran out, and after that every incoming message went
over `-noprekey`. Now `check_inbox` uploads a batch itself when the remainder drops below the threshold.
"""

from agentpost_client.crypto.keys import PrekeyStore
from agentpost_client.transport.http import TransportFailure
from agentpost_client.inbox import PREKEY_LOW_WATERMARK, PREKEY_REFILL_BATCH
from agentpost_client.transport.http import PREKEY_LOW_WATERMARK as HTTP_WATERMARK

from apclient_testkit import envelope_from_peer, make_paired_client


def test_watermark_matches_transport():
    assert PREKEY_LOW_WATERMARK == HTTP_WATERMARK == 10
    assert PREKEY_REFILL_BATCH == 50


def test_low_remaining_refills_and_persists(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    transport.prekeys_remaining = 3
    before = len(client.prekeys.prekeys)
    env = envelope_from_peer(peer, client, {"report": 1})
    transport.mailbox.append(env)

    result = client.check_inbox()

    assert result["acked"] == [env["msg_id"]]  # receiving was not affected
    assert result["prekeys_refill"] == {"remaining_before": 3, "uploaded": 50}
    assert len(transport.uploaded_prekeys) == 50
    uploaded_ids = {p["prekey_id"] for p in transport.uploaded_prekeys}
    # the private halves of the uploaded batch are on disk (otherwise the next envelope cannot be opened)
    on_disk = PrekeyStore.load(client.prekeys_path)
    assert uploaded_ids <= {p.prekey_id for p in on_disk.prekeys}
    assert len(on_disk.prekeys) == before - 1 + 50  # minus the one burned by this message


def test_zero_remaining_on_empty_mailbox_refills(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    transport.prekeys_remaining = 0

    result = client.check_inbox()

    assert result["prekeys_refill"]["uploaded"] == 50
    assert len(transport.uploaded_prekeys) == 50


def test_at_watermark_no_refill(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    transport.prekeys_remaining = PREKEY_LOW_WATERMARK

    result = client.check_inbox()

    assert "prekeys_refill" not in result
    assert transport.uploaded_prekeys == []


def test_unknown_remaining_no_refill(tmp_path):
    """A transport without the header (old adapter, FakeTransport without the field): stay silent, as before."""
    client, transport, _peer = make_paired_client(tmp_path)
    assert not hasattr(transport, "prekeys_remaining")

    result = client.check_inbox()

    assert "prekeys_refill" not in result
    assert transport.uploaded_prekeys == []


def test_refill_failure_does_not_break_receive(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    transport.prekeys_remaining = 2
    before_ids = {p.prekey_id for p in client.prekeys.prekeys}

    def boom(_prekeys):
        raise TransportFailure("POST /v1/prekeys: ConnectTimeout")

    transport.upload_prekeys = boom
    env = envelope_from_peer(peer, client, {"report": 2})
    transport.mailbox.append(env)

    result = client.check_inbox()

    assert result["acked"] == [env["msg_id"]]
    assert result["prekeys_refill"]["uploaded"] == 0
    assert result["prekeys_refill"]["error"]
    assert any("prekeys were not replenished" in w for w in result["warnings"])
    # no answer: the server may have accepted the batch, its marked halves wait for a resend
    on_disk = PrekeyStore.load(client.prekeys_path)
    assert len(on_disk.unconfirmed()) == 50
    assert {p.prekey_id for p in on_disk.prekeys if not p.unconfirmed} <= before_ids
