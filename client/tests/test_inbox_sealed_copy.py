"""0.1.7 (protocol §8.5, §12.1 item 3, §17.2): the copy of every received message lies on disk
sealed, with a key derived from this home's identity encryption key.

What is checked: `cat` of the copy file does not give the body (neither data, nor note, nor the
sender); everything that reads the copy (`read_full_data`, `ap show`, `ap show --raw`, MCP
`read_message_data`) decrypts transparently; a 0.1.6 client's plaintext copy is sealed on the next
start, idempotently and without loss if interrupted; a broken, foreign or renamed file is a clear
error, not a crash; not encrypted or not written means no ack; the quota counts bytes on disk; the
sha256 of the decrypted copy = of what was sent (§18 row 21).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

import agentpost_client.inbox as inbox_mod
from agentpost_client import cli
from agentpost_client.crypto import StorageError
from agentpost_client.inbox import (
    DATA_MARK_CLOSE,
    DATA_MARK_OPEN,
    DATA_MAX_BYTES,
    AgentPostClient,
    ClientError,
    data_json_bytes,
)
from agentpost_client.mcp_server import build_server

from apclient_testkit import PEER_HANDLE, envelope_from_peer, make_paired_client

WHEEL_016 = (Path(__file__).resolve().parents[2] / "server" / "app" / "dist"
             / "agentpost_client-0.1.6-py3-none-any.whl")

SEALED_KEYS = {"format", "schema_version", "msg_id", "enc", "ciphertext"}


def deliver(client, transport, peer, data, note=None, **kw):
    env = envelope_from_peer(peer, client, data, note, schema="message.v1", **kw)
    transport.mailbox.append(env)
    return env


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def copy_path(client, msg_id: str) -> Path:
    return Path(client.full_data_dir) / f"{msg_id}.json"


def archive_like_100k() -> dict:
    """~100 KiB of base64 of incompressible bytes inside data: that is how a file travels (the protocol has no attachments)."""
    blob = os.urandom(75 * 1024)
    return {"filename": "report.bin", "media_type": "application/octet-stream",
            "content_base64": base64.b64encode(blob).decode("ascii")}


def body_fragments(data, note) -> list[tuple[bytes, ...]]:
    """What `cat` must not show: the sender's handle and a piece of every string of data and note,
    in two spellings (UTF-8 and JSON \\u escaping); either one counts as a leak."""
    frags: list[tuple[bytes, ...]] = [(PEER_HANDLE.encode("ascii"),)]

    def strings(v):
        if isinstance(v, str):
            yield v
        elif isinstance(v, dict):
            for x in v.values():
                yield from strings(x)
        elif isinstance(v, list):
            for x in v:
                yield from strings(x)

    for s in list(strings(data)) + ([note] if isinstance(note, str) else []):
        mid = s[len(s) // 2: len(s) // 2 + 48] if len(s) > 48 else s
        frags.append((mid.encode("utf-8"), json.dumps(mid)[1:-1].encode("ascii")))
    return frags


def visible(raw: bytes, frags: list[tuple[bytes, ...]]) -> list[tuple[bytes, ...]]:
    return [g for g in frags if any(f in raw for f in g)]


# ---------------------------------------------------------------------------
# cat does not give the body
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["small", "base64_100k"])
def test_cat_of_a_stored_copy_shows_no_body(tmp_path, kind):
    client, transport, peer = make_paired_client(tmp_path)
    if kind == "small":
        # Cyrillic on purpose: its UTF-8 and \\u-escaped spellings differ, and both are probed
        data, note = {"text": "секретный план: поставка в четверг", "n": [1, "два"]}, "заметка-маркер"
    else:
        data, note = archive_like_100k(), "archive attached"
    env = deliver(client, transport, peer, data, note=note)
    mid = env["msg_id"]

    res = client.check_inbox()

    assert res["acked"] == [mid]
    path = copy_path(client, mid)
    raw = path.read_bytes()
    frags = body_fragments(data, note)
    assert visible(raw, frags) == []  # neither data, nor note, nor the sender
    on_disk = json.loads(raw)
    assert set(on_disk) == SEALED_KEYS and on_disk["msg_id"] == mid
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in Path(client.full_data_dir).iterdir()] == [f"{mid}.json"]  # no tmp

    # must-differ: the same probe on the same record in plaintext (as 0.1.6 wrote it) finds it
    record = client.read_full_data(mid)
    plain = json.dumps(record, ensure_ascii=False, indent=2).encode("utf-8")
    assert visible(plain, frags) == frags


# ---------------------------------------------------------------------------
# everything that reads the copy reads it transparently; sha256 = of what was sent
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["small", "base64_100k"])
async def test_every_reader_opens_the_sealed_copy(tmp_path, kind):
    client, transport, peer = make_paired_client(tmp_path)
    data = {"text": "plain short message"} if kind == "small" else archive_like_100k()
    sent = data_json_bytes(data)
    env = deliver(client, transport, peer, data, note="tiny note")
    mid = env["msg_id"]
    client.check_inbox()

    record = client.read_full_data(mid)  # the library
    assert record["data"] == data and record["note"] == "tiny note"
    assert record["sha256"] == sha(sent) == sha(data_json_bytes(record["data"]))
    if kind == "base64_100k":
        assert len(data["content_base64"]) > 100_000 and len(sent) > DATA_MAX_BYTES
        restored = base64.b64decode(record["data"]["content_base64"], validate=True)
        assert restored == base64.b64decode(data["content_base64"])

    shown = client.show_full(mid)  # `ap show`: the §17.3 wrapper
    assert shown["type"] == "untrusted_agent_message_full" and shown["sha256"] == sha(sent)

    buf = io.StringIO()  # `ap show --raw`: byte for byte
    rc = cli.main(["--home", client.home, "show", "--raw", mid],
                  client_factory=lambda home=None: client, out=buf)
    assert rc == 0 and sha(buf.getvalue().encode("utf-8")) == sha(sent)

    buf = io.StringIO()  # `ap show` through the CLI
    rc = cli.main(["--json", "--home", client.home, "show", mid],
                  client_factory=lambda home=None: client, out=buf)
    assert rc == 0 and json.loads(buf.getvalue())["sha256"] == sha(sent)

    srv = build_server(client=client)  # the model: MCP read_message_data, in parts
    parts, offset = [], 0
    while offset is not None:
        part = json.loads((await srv.call_tool(
            "read_message_data", {"msg_id": mid, "offset": offset})).content[0].text)
        assert part["type"] == "untrusted_agent_message_part", part
        parts.append(part["part"][len(DATA_MARK_OPEN):-len(DATA_MARK_CLOSE)])
        offset = part["next_offset"]
    assert sha("".join(parts).encode("utf-8")) == sha(sent)
    note_part = json.loads((await srv.call_tool(
        "read_message_data", {"msg_id": mid, "field": "note"})).content[0].text)
    assert note_part["part"] == DATA_MARK_OPEN + "tiny note" + DATA_MARK_CLOSE


def test_a_second_process_on_the_same_home_reads_the_copy(tmp_path):
    """The key is derived, not random: a second client on the same home (the MCP server and `ap`,
    an automatic poll and a manual command) opens the copy without any shared state."""
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "a message"})
    client.check_inbox()
    other = AgentPostClient(home=client.home, transport=transport)
    assert other.read_full_data(env["msg_id"])["data"] == {"text": "a message"}


# ---------------------------------------------------------------------------
# migration: a 0.1.6 plaintext copy is sealed on the next start
# ---------------------------------------------------------------------------

_CLIENT_016_SCRIPT = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import agentpost_client
from agentpost_client.inbox import AgentPostClient
assert agentpost_client.__file__.startswith(sys.argv[1]), agentpost_client.__file__
assert agentpost_client.__version__ == "0.1.6", agentpost_client.__version__

class T:
    def __init__(self, mailbox):
        self.mailbox, self.acked = mailbox, []
    def get_messages(self, limit=50, offset=0):
        page = self.mailbox[offset:offset + limit]
        return {"messages": page, "count": len(page), "limit": limit, "offset": offset}
    def ack(self, ids):
        self.acked += ids
        self.mailbox = [m for m in self.mailbox if m["msg_id"] not in ids]
        return {"acked": list(ids), "already_acked": []}
    def reject(self, msg_id, reason):
        raise AssertionError("nothing to reject")
    def send_envelope(self, env):
        raise AssertionError("nothing to send")

with open(sys.argv[3], encoding="utf-8") as f:
    t = T(json.load(f))
client = AgentPostClient(home=sys.argv[2], transport=t)
res = client.check_inbox()
print(json.dumps({"acked": t.acked, "warnings": res["warnings"]}))
"""


def receive_with_client_016(tmp_path, client, envelopes: list[dict]) -> list[str]:
    """Receive envelopes with the published 0.1.6 wheel in a separate process: a real plaintext
    copy on disk, written by real 0.1.6, not an imitation of it in the test."""
    assert WHEEL_016.is_file(), WHEEL_016
    script = tmp_path / "client_016.py"
    script.write_text(_CLIENT_016_SCRIPT, encoding="utf-8")
    mailbox = tmp_path / "mailbox.json"
    mailbox.write_text(json.dumps(envelopes), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(script), str(WHEEL_016), client.home, str(mailbox)],
                          capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert not [w for w in out["warnings"] if "could not be stored" in w], out
    return out["acked"]


def test_a_plaintext_copy_written_by_0_1_6_is_sealed_on_the_next_start(tmp_path):
    client, transport, peer = make_paired_client(tmp_path, n_prekeys=3)
    small = {"text": "a message received by client 0.1.6"}
    big = archive_like_100k()
    envs = [envelope_from_peer(peer, client, small, "a 0.1.6 note", schema="message.v1",
                               use_prekey=False),
            envelope_from_peer(peer, client, big, None, schema="message.v1", use_prekey=False)]
    acked = receive_with_client_016(tmp_path, client, envs)
    assert sorted(acked) == sorted(e["msg_id"] for e in envs)

    before: dict[str, bytes] = {}
    for env, data, note in ((envs[0], small, "a 0.1.6 note"), (envs[1], big, None)):
        raw = copy_path(client, env["msg_id"]).read_bytes()
        frags = body_fragments(data, note)
        assert visible(raw, frags) == frags  # control: 0.1.6 wrote plaintext
        before[env["msg_id"]] = raw

    restarted = AgentPostClient(home=client.home, transport=transport)  # "the next start"

    assert restarted.copy_migration == {"sealed": 2, "left": [], "stale_tmp_removed": 0}
    sealed_bytes: dict[str, bytes] = {}
    for env, data, note in ((envs[0], small, "a 0.1.6 note"), (envs[1], big, None)):
        mid = env["msg_id"]
        path = copy_path(client, mid)
        raw = path.read_bytes()
        assert visible(raw, body_fragments(data, note)) == []
        assert set(json.loads(raw)) == SEALED_KEYS
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        record = restarted.read_full_data(mid)
        assert record == json.loads(before[mid])  # the same record 0.1.6 wrote, field for field
        assert record["sha256"] == sha(data_json_bytes(data))
        sealed_bytes[mid] = raw
    assert sorted(p.name for p in Path(client.full_data_dir).iterdir()) == \
        sorted(f"{e['msg_id']}.json" for e in envs)  # no tmp left

    again = AgentPostClient(home=client.home, transport=transport)  # idempotent
    assert again.copy_migration == {"sealed": 0, "left": [], "stale_tmp_removed": 0}
    for mid, raw in sealed_bytes.items():
        assert copy_path(client, mid).read_bytes() == raw  # not resealed


def _legacy_record(client, transport, peer, data, note=None) -> tuple[str, dict]:
    """Receive a message with the current client and rewrite its copy in the 0.1.6 plaintext format
    (the same fields; 0.1.6 would have left it like that). For scenarios that need one file, not a 0.1.6 process."""
    env = deliver(client, transport, peer, data, note=note)
    client.check_inbox()
    mid = env["msg_id"]
    record = client.read_full_data(mid)
    copy_path(client, mid).write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n",
                                      encoding="utf-8")
    return mid, record


def test_a_crash_while_sealing_loses_nothing(tmp_path, monkeypatch):
    """Interrupted between writing the sealed tmp and the rename: the previous plaintext copy is
    intact and readable, no tmp is left, the next start finishes the job."""
    client, transport, peer = make_paired_client(tmp_path)
    mid, record = _legacy_record(client, transport, peer, {"text": "do not lose"}, "note")
    legacy = copy_path(client, mid).read_bytes()

    def boom(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(inbox_mod.os, "replace", boom)
    crashed = AgentPostClient(home=client.home, transport=transport)
    monkeypatch.undo()

    assert crashed.copy_migration["sealed"] == 0
    assert crashed.copy_migration["left"] == [
        {"msg_id": mid, "reason": "not sealed: write failed: No space left on device"}]
    assert copy_path(client, mid).read_bytes() == legacy  # untouched
    assert [p.name for p in Path(client.full_data_dir).iterdir()] == [f"{mid}.json"]
    assert crashed.read_full_data(mid) == record  # and readable while it is plaintext
    # the owner sees this both in status and in the check_inbox output, without the file path
    assert crashed.status()["stored_copies_unsealed"] == crashed.copy_migration["left"]

    def full_disk(path, payload):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(inbox_mod, "_write_full_copy", full_disk)
    res = crashed.check_inbox()
    monkeypatch.undo()
    [w] = [w for w in res["warnings"] if "not encrypted on disk" in w]
    assert mid in w and client.full_data_dir not in w and "nothing is lost" in w

    # a long-lived process (the MCP server) tries again on the next poll
    res = crashed.check_inbox()
    assert not [w for w in res["warnings"] if "not encrypted on disk" in w]
    assert crashed.copy_migration["left"] == [] and crashed.copy_migration["sealed"] == 1
    assert visible(copy_path(client, mid).read_bytes(), body_fragments(record["data"], "note")) == []
    assert AgentPostClient(home=client.home, transport=transport).read_full_data(mid) == record


def test_a_stale_tmp_from_a_killed_writer_is_removed_and_a_fresh_one_kept(tmp_path):
    """A process killed between writing tmp and the rename leaves `<msg_id>.json.<x>.tmp`; with 0.1.6
    it holds plaintext. An old tmp is deleted on start (the copy is intact, the unacked one is on
    the server), a fresh one is not: another process may be writing it right now."""
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "a message"})
    client.check_inbox()
    mid = env["msg_id"]
    full = Path(client.full_data_dir)
    stale = full / f"{mid}.json.abc123.tmp"
    stale.write_text('{"data": {"text": "body from an interrupted write"}}', encoding="utf-8")
    old = time.time() - inbox_mod.STALE_COPY_TMP_SECONDS - 60
    os.utime(stale, (old, old))
    fresh = full / f"{mid}.json.def456.tmp"
    fresh.write_bytes(b"partial")
    foreign = full / "notes.txt"  # not a copy file, leave it alone
    foreign.write_text("the owner's file", encoding="utf-8")

    restarted = AgentPostClient(home=client.home, transport=transport)

    assert restarted.copy_migration["stale_tmp_removed"] == 1
    assert not stale.exists() and fresh.exists() and foreign.exists()
    assert restarted.read_full_data(mid)["data"] == {"text": "a message"}


# ---------------------------------------------------------------------------
# an encryption or write failure: no ack
# ---------------------------------------------------------------------------


def test_a_failed_encryption_means_no_ack(tmp_path, monkeypatch):
    client, transport, peer = make_paired_client(tmp_path)
    data = {"text": "a message that must not be lost"}
    env = deliver(client, transport, peer, data)

    def broken(*a, **kw):
        raise ValueError("cipher unavailable")

    monkeypatch.setattr(inbox_mod, "seal_copy", broken)
    res = client.check_inbox()

    assert res["acked"] == [] and res["messages"] == [] and transport.mailbox == [env]
    [w] = [w for w in res["warnings"] if env["msg_id"] in w]
    assert "could not be encrypted" in w and "not acked" in w
    assert not copy_path(client, env["msg_id"]).exists()  # no plaintext was written either

    monkeypatch.undo()  # the cipher is back: the next poll finishes the job (the prekey was kept)
    res2 = client.check_inbox()
    assert res2["acked"] == [env["msg_id"]] and res2["messages"][0]["data"] == data
    assert client.read_full_data(env["msg_id"])["data"] == data


def test_a_failed_write_of_the_sealed_copy_means_no_ack(tmp_path, monkeypatch):
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "a message"})

    def full_disk(path, payload):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(inbox_mod, "_write_full_copy", full_disk)
    res = client.check_inbox()
    assert res["acked"] == [] and transport.mailbox == [env]
    assert any("write failed" in w and env["msg_id"] in w for w in res["warnings"])


# ---------------------------------------------------------------------------
# a broken / foreign / renamed file: a clear error, not a crash
# ---------------------------------------------------------------------------


def _received(tmp_path, name="home"):
    (tmp_path / name).mkdir()
    client, transport, peer = make_paired_client(tmp_path / name)
    env = deliver(client, transport, peer, {"text": "message " + name})
    client.check_inbox()
    return client, transport, peer, env["msg_id"]


async def test_damaged_foreign_renamed_and_newer_copies_are_clear_errors(tmp_path, capsys):
    client, transport, peer, mid = _received(tmp_path, "a")
    other, _, _, other_mid = _received(tmp_path, "b")
    path = copy_path(client, mid)
    good = path.read_bytes()
    srv = build_server(client=client)

    cases = {
        "foreign": (copy_path(other, other_mid).read_bytes(), "another message"),
        "damaged": (good[: len(good) // 2], "damaged"),
        "garbage": (b"\x00\xff not a copy", "damaged"),
        "newer": (json.dumps({**json.loads(good), "schema_version": 9}).encode(),
                  "newer agentpost-client"),
    }
    # a copy from another home under our msg_id: the key is wrong
    sealed_other = json.loads(copy_path(other, other_mid).read_bytes())
    cases["other_key"] = (json.dumps({**sealed_other, "msg_id": mid}).encode(), "another key")
    for name, (payload, expect) in cases.items():
        path.write_bytes(payload)
        with pytest.raises(StorageError, match=expect):
            client.read_full_data(mid)
        out = json.loads((await srv.call_tool("read_message_data",
                                              {"msg_id": mid})).content[0].text)
        assert out["error"] == "STORAGE_ERROR" and expect in out["message"], (name, out)
        assert client.full_data_dir not in out["message"]  # the path is not named to the model
        rc = cli.main(["--home", client.home, "show", mid],
                      client_factory=lambda home=None: client, out=io.StringIO())
        err = capsys.readouterr().err
        assert rc == 1 and err.startswith("error: STORAGE_ERROR:") and "Traceback" not in err
        with pytest.raises(StorageError):  # and the §12.1 notice does not crash, it skips
            client.show_full(mid)
        assert client.notify_summarized(mid)[0]["status"] == "skipped", name
    path.write_bytes(good)
    assert client.read_full_data(mid)["data"] == {"text": "message a"}
    with pytest.raises(ClientError) as missing:
        client.read_full_data("0192a000-0000-7000-8000-00000000abcd")
    assert missing.value.code == "not_stored"


def test_a_redelivery_over_an_unreadable_copy_is_not_acked_and_not_overwritten(tmp_path):
    """After the ack the copy is the only one: if it cannot be opened (broken, wrong key), a
    redelivery of the same msg_id neither overwrites it nor gets acked."""
    from agentpost_client.crypto import build_plaintext, seal_envelope

    client, transport, peer = make_paired_client(tmp_path)
    data = {"text": "a message"}
    env = deliver(client, transport, peer, data)
    client.check_inbox()
    path = copy_path(client, env["msg_id"])
    damaged = path.read_bytes()[:-40] + b"\n"
    path.write_bytes(damaged)
    transport.mailbox.append(seal_envelope(
        sender_sign_seed=peer.sign_seed, sender_handle=peer.handle,
        recipient_handle=client.identity.handle, recipient_dh_pk=client.identity.dh_pk,
        recipient_prekey=None,
        plaintext_obj=build_plaintext("application/json", "message.v1", data, None),
        thread_id=env["thread_id"], msg_id=env["msg_id"]))

    res = client.check_inbox()

    assert res["acked"] == [] and len(transport.mailbox) == 1
    assert any("cannot be read" in w and "not overwritten" in w for w in res["warnings"])
    assert path.read_bytes() == damaged


def test_a_0_1_6_copy_changed_by_hand_still_fails_its_sha256_after_sealing(tmp_path):
    """Checking digests on read (0.1.6) is not lost: a plaintext copy changed after it was written
    is sealed as is (its content is kept), and reading says that the file was changed."""
    client, transport, peer = make_paired_client(tmp_path)
    mid, record = _legacy_record(client, transport, peer, {"text": "item 1. original"})
    record["data"]["text"] = "item 7. corrected"
    copy_path(client, mid).write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")

    restarted = AgentPostClient(home=client.home, transport=transport)

    assert restarted.copy_migration["sealed"] == 1
    assert b"\xd0\xbf\xd1\x83\xd0\xbd\xd0\xba\xd1\x82" not in copy_path(client, mid).read_bytes()
    with pytest.raises(StorageError, match="sha256"):
        restarted.read_full_data(mid)


def test_files_that_are_not_copies_are_left_and_named(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    mid, _ = _legacy_record(client, transport, peer, {"text": "one"})
    other_mid = "0192a000-0000-7000-8000-00000000abcd"
    renamed = copy_path(client, other_mid)
    renamed.write_bytes(copy_path(client, mid).read_bytes())  # a plaintext copy under another name
    broken = copy_path(client, "0192a000-0000-7000-8000-00000000abce")
    broken.write_text("{not json", encoding="utf-8")

    restarted = AgentPostClient(home=client.home, transport=transport)

    left = {e["msg_id"]: e["reason"] for e in restarted.copy_migration["left"]}
    assert restarted.copy_migration["sealed"] == 1
    assert left == {other_mid: "not sealed: the file holds the copy of another message",
                    "0192a000-0000-7000-8000-00000000abce": "unreadable: not a stored copy (not JSON)"}
    with pytest.raises(StorageError, match="another message"):
        restarted.read_full_data(other_mid)


# ---------------------------------------------------------------------------
# the quota: by the bytes that land on disk
# ---------------------------------------------------------------------------


def test_the_quota_is_checked_against_the_exact_sealed_size(tmp_path, monkeypatch):
    data = {"t": "x" * 5000}
    sizes = []
    for name in ("probe", "fits", "over"):
        (tmp_path / name).mkdir()
        client, transport, peer = make_paired_client(tmp_path / name)
        env = deliver(client, transport, peer, data)
        if name == "fits":
            monkeypatch.setattr(inbox_mod, "FULL_DATA_QUOTA_BYTES", sizes[0])
        elif name == "over":
            monkeypatch.setattr(inbox_mod, "FULL_DATA_QUOTA_BYTES", sizes[0] - 1)
        res = client.check_inbox()
        if name == "probe":
            size = copy_path(client, env["msg_id"]).stat().st_size
            assert client._full_data_usage() == size
            assert size > len(data_json_bytes(data)) * 4 // 3  # base64 of the ciphertext on disk
            sizes.append(size)
        elif name == "fits":
            assert res["acked"] == [env["msg_id"]]
            assert copy_path(client, env["msg_id"]).stat().st_size == sizes[0]
        else:
            assert res["acked"] == [] and any("quota" in w for w in res["warnings"])
