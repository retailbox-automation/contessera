"""Outcome of a prekey upload (§6.2/§8.2) and state file locks with a wait limit."""

import json
import os
import subprocess
import sys
import time

import pytest

from agentpost_client import inbox
from agentpost_client.crypto import PrekeyStore
from agentpost_client.inbox import AgentPostClient, ClientError
from agentpost_client.transport.http import ApiResponseError, ProtocolViolation, TransportFailure

from apclient_testkit import SERVER_URL, FakeTransport, envelope_from_peer, make_paired_client


class Pool:
    """Server of §6.2: a batch is atomic, a repeated id is a refusal. `fail` is how the call ends;
    `applied` tells whether the server had stored the batch."""

    def __init__(self, transport):
        self.ids, self.calls, self.fail, self.applied = set(), [], None, False
        transport.upload_prekeys = self

    def __call__(self, prekeys):
        ids = [p["prekey_id"] for p in prekeys]
        self.calls.append(ids)
        if self.fail is not None and not self.applied:
            raise self.fail
        if self.ids & set(ids):
            raise ApiResponseError(400, "duplicate_prekey_id")
        self.ids |= set(ids)
        if self.fail is not None:
            raise self.fail
        return {"accepted": len(ids)}


@pytest.fixture
def world(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    return client, transport, peer, Pool(transport)


def disk_ids(client):
    return {p.prekey_id for p in PrekeyStore.load(client.prekeys_path).prekeys}


UNKNOWN = [TransportFailure("POST /v1/prekeys: ReadTimeout"), ProtocolViolation("html", 502),
           ApiResponseError(503, "service_unavailable"), ProtocolViolation("html", 408),
           ApiResponseError(401, "replay_detected")]
REFUSED = [ApiResponseError(401, "clock_skew"), ApiResponseError(413, "prekey_quota_exceeded"),
           ApiResponseError(429, "rate_limited"), ApiResponseError(400, "duplicate_prekey_id")]


@pytest.mark.parametrize("exc", UNKNOWN, ids=lambda e: f"{e.error}-{getattr(e, 'status_code', 0)}")
@pytest.mark.parametrize("applied", [True, False])
def test_unknown_outcome_keeps_the_halves_and_resends_the_same_batch(world, exc, applied):
    client, _t, _p, pool = world
    pool.fail, pool.applied = exc, applied
    with pytest.raises(type(exc)):
        client.rotate_prekeys(4)
    assert set(pool.calls[0]) <= disk_ids(client)

    pool.fail = None
    again = AgentPostClient(home=client.home, transport=client.transport)  # a new run of `ap`
    assert again.rotate_prekeys(4)["uploaded"] == 4
    assert pool.calls[1] == pool.calls[0]
    # the server already had the batch: rotate promised new keys and uploads more; else the resend is enough
    assert len(pool.calls) == (3 if applied else 2)
    assert pool.ids <= disk_ids(client)
    assert not PrekeyStore.load(client.prekeys_path).unconfirmed()


@pytest.mark.parametrize("exc", REFUSED, ids=lambda e: e.error)
def test_clear_refusal_drops_the_batch_and_never_reuses_its_ids(world, exc):
    client, _t, _p, pool = world
    before = disk_ids(client)
    pool.fail = exc
    with pytest.raises(ApiResponseError):
        client.rotate_prekeys(4)
    assert disk_ids(client) == before
    pool.fail = None
    client.rotate_prekeys(4)
    assert not set(pool.calls[0]) & set(pool.calls[1])


def test_refusal_of_a_resend_says_nothing_about_the_first_attempt(world):
    client, _t, _p, pool = world
    pool.fail, pool.applied = TransportFailure("lost"), True
    with pytest.raises(TransportFailure):
        client.rotate_prekeys(4)
    pool.fail, pool.applied = ApiResponseError(401, "clock_skew"), False
    with pytest.raises(ApiResponseError):
        client.rotate_prekeys(4)
    assert pool.ids <= disk_ids(client)


def test_a_letter_on_the_lost_batch_opens_and_settles_it(world):
    client, transport, peer, pool = world
    pool.fail, pool.applied = TransportFailure("lost"), True
    with pytest.raises(TransportFailure):
        client.rotate_prekeys(1)
    pool.fail = None
    lost = client.prekeys.prekeys[-1]
    client.prekeys.prekeys.insert(0, client.prekeys.prekeys.pop())  # the letter will take this one
    transport.mailbox.append(envelope_from_peer(peer, client, {"x": 1}))
    assert client.check_inbox(ack=False)["messages"][0]["data"] == {"x": 1}
    assert client.prekeys.find(lost.prekey_id).used
    client.rotate_prekeys(1)
    assert pool.calls[1] != pool.calls[0] and len(pool.calls) == 2


def test_long_outage_does_not_grow_the_store(world):
    client, transport, _p, pool = world
    transport.prekeys_remaining = 2
    before = disk_ids(client)
    pool.fail = TransportFailure("down")
    for _ in range(5):
        assert client.check_inbox()["prekeys_refill"]["error"] == "transport_failure"
    assert len(disk_ids(client) - before) == 50
    assert all(c == pool.calls[0] for c in pool.calls)


def test_register_confirms_the_lost_batch_instead_of_adding_one(tmp_path):
    transport = FakeTransport()
    pool = Pool(transport)
    pool.fail, pool.applied = TransportFailure("lost"), True
    client = AgentPostClient(home=str(tmp_path), transport=transport)
    with pytest.raises(TransportFailure):
        client.register("fresh-agent", SERVER_URL)
    pool.fail = None
    client = AgentPostClient(home=str(tmp_path), transport=transport)
    assert client.register()["prekeys_uploaded"] == 50
    assert len(pool.ids) == 50 and pool.ids == disk_ids(client)
    assert client.register()["prekeys_uploaded"] == 0 and len(pool.calls) == 2


@pytest.fixture
def two(tmp_path):
    """Two processes on one home: a is long-lived, b was started next to it."""
    a, transport, peer = make_paired_client(tmp_path)
    return a, AgentPostClient(home=a.home, transport=transport), transport, peer


def test_prekeys_uploaded_by_another_process_are_kept_and_usable(two):
    a, b, transport, peer = two
    b.rotate_prekeys(4)
    a.rotate_prekeys(4)
    ids = [p["prekey_id"] for p in transport.uploaded_prekeys]
    assert len(ids) == len(set(ids)) == 8  # two processes never got one id
    on_disk = {p.prekey_id for p in PrekeyStore.load(a.prekeys_path).prekeys}
    assert set(ids) <= on_disk
    b.rotate_prekeys(1)  # process a does not know about this record yet
    b.prekeys.prekeys.reverse()
    transport.mailbox.append(envelope_from_peer(peer, b, {"x": 1}))
    assert a.check_inbox()["messages"][0]["data"] == {"x": 1}


def test_spent_prekey_does_not_come_back(two):
    a, b, transport, peer = two
    transport.mailbox.append(envelope_from_peer(peer, b, {"x": 1}))
    spent = b.prekeys.prekeys[0].prekey_id
    b.check_inbox()
    a._save_prekeys()
    assert PrekeyStore.load(a.prekeys_path).find(spent) is None


def test_confirmation_of_another_process_is_not_revoked(world):
    client, transport, _p, pool = world
    pool.fail = TransportFailure("lost")
    with pytest.raises(TransportFailure):
        client.rotate_prekeys(4)
    pool.fail = None
    AgentPostClient(home=client.home, transport=transport).rotate_prekeys(4)
    client._save_prekeys()  # in the memory of this process the batch is still unanswered
    assert not PrekeyStore.load(client.prekeys_path).unconfirmed()


def test_file_without_the_mark_is_read_as_confirmed(world):
    client, *_ = world
    raw = json.load(open(client.prekeys_path, encoding="utf-8"))
    assert all("unconfirmed" not in p for p in raw["prekeys"])
    assert not PrekeyStore.load(client.prekeys_path).unconfirmed()


# --- locks ---

HOLDER = """
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print("held", flush=True)
sys.stdin.read()
"""


@pytest.fixture
def held():
    procs = []

    def hold(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        p = subprocess.Popen([sys.executable, "-c", HOLDER, path], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        procs.append(p)
        assert p.stdout.readline() == "held\n"
        return p

    yield hold
    for p in procs:
        p.stdin.close()
        p.wait(10)


@pytest.mark.parametrize("name,action", [
    ("prekeys.lock", lambda c: c._save_prekeys()),
    ("prekeys-upload.lock", lambda c: c.rotate_prekeys(1)),
])
def test_stuck_process_gives_an_error_not_an_endless_wait(world, held, monkeypatch, name, action):
    client = world[0]
    monkeypatch.setattr(inbox._flock, "__defaults__", (0.2,), raising=False)
    monkeypatch.setattr(AgentPostClient._file_locked.__wrapped__, "__defaults__", (0.2,))
    monkeypatch.setattr(AgentPostClient._upload_new_prekeys, "__kwdefaults__",
                        {"wait": 0.2, "first": False})
    holder = held(os.path.join(client.home, name))
    with pytest.raises(ClientError) as exc:
        action(client)
    assert exc.value.code == "home_locked"
    holder.kill()  # it died: the system releases the lock
    holder.wait(10)
    action(client)


def test_mail_is_received_while_another_process_refills(world, held):
    client, transport, peer, pool = world
    transport.prekeys_remaining = 1
    env = envelope_from_peer(peer, client, {"x": 1})
    transport.mailbox.append(env)
    held(os.path.join(client.home, "prekeys-upload.lock"))
    started = time.monotonic()
    result = client.check_inbox()
    assert time.monotonic() - started < 15  # the wait limit for another upload is a minute
    assert result["acked"] == [env["msg_id"]] and "prekeys_refill" not in result
    assert pool.calls == []


FIRST_RUN = """
import json, sys
sys.path[:0] = sys.argv[3:5]
from agentpost_client.inbox import AgentPostClient
from agentpost_client.crypto import Identity
from apclient_testkit import FakeTransport
real = Identity.generate.__func__
def slow(cls, *a, **k):
    out = real(cls, *a, **k)
    import time; time.sleep(0.4)
    return out
Identity.generate = classmethod(slow)
t = FakeTransport()
c = AgentPostClient(home=sys.argv[1], transport=t)
print("ready", flush=True); sys.stdin.readline()
c.register(sys.argv[2], "https://agentpost.test")
print(json.dumps(t.registered[-1]), flush=True)
"""


def test_two_first_runs_share_one_identity(tmp_path):
    here = os.path.dirname(os.path.abspath(__file__))
    procs = [subprocess.Popen([sys.executable, "-c", FIRST_RUN, str(tmp_path), "twin-agent",
                               os.path.dirname(here), here], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) for _ in range(2)]
    for p in procs:
        assert p.stdout.readline() == "ready\n"
    for p in procs:
        p.stdin.write("go\n")
        p.stdin.flush()
    sent = [json.loads(p.communicate(timeout=60)[0]) for p in procs]
    assert sent[0] == sent[1]  # the server got the same keys
    from agentpost_client.crypto import Identity
    from agentpost_client.crypto.keys import b64e
    assert sent[0]["ed25519_pk"] == b64e(Identity.load(str(tmp_path / "identity.json")).sign_pk)
