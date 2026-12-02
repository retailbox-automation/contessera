"""0.1.7 (protocol §12.1 items 4–5): the path to the copy is never named on any path, including
refusal paths; `ap show --raw` prints exactly the bytes of data.

A copy of every received message is stored before the §17.3 sanitizer, so neither the path to it
nor its directory is ever named to the model. In 0.1.6 this held only on the normal path, while
refusals returned the directory as is:
- `read_message_data` / `ap show` for a msg_id without a copy (`not_stored`: the message was
  received by an old client or another home, the copy was deleted, a typo);
- an exhausted copy quota, in the check_inbox `warnings` (MCP, `ap --json inbox`, `ap inbox`);
- an unreadable copy: `str(OSError)` carries the file name.
Also covered here are paths that held before, but only because the code used `strerror` rather
than `str(exc)`: a failure writing the copy, a 0.1.6 copy that could not be sealed (check_inbox,
status), a redelivery over an unreadable copy, a failure of the notice journal.

Every surface is checked against one list of path markers; a synthetic sample with a path proves
the list itself is not blind (must-light on synthetic data, not on the object's content).

`ap show --raw`: before 0.1.7 the output went through print, there was an extra newline at the
end, and the sha256 of the output did not match the sha256 on the card.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import agentpost_client.inbox as inbox_mod
import pytest
from agentpost_client import cli
from agentpost_client.crypto import StorageError
from agentpost_client.inbox import (
    DATA_MAX_BYTES,
    AgentPostClient,
    ClientError,
    data_json_bytes,
    new_mandate_id,
)
from agentpost_client.mcp_server import build_server
from apclient_testkit import envelope_from_peer, make_paired_client

CLIENT_SRC = Path(__file__).resolve().parents[1]


def deliver(client, transport, peer, data, note=None):
    env = envelope_from_peer(peer, client, data, note, schema="message.v1", use_prekey=False)
    transport.mailbox.append(env)
    return env


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def copy_path(client, msg_id: str) -> Path:
    return Path(client.full_data_dir) / f"{msg_id}.json"


def path_markers(client) -> list[str]:
    """Everything that would tell the model where the copy lives: the copies directory, home and the path tail."""
    marks = {str(client.full_data_dir), os.path.realpath(client.full_data_dir),
             str(client.home), os.path.realpath(client.home),
             "inbox/full", "inbox" + os.sep + "full"}
    return sorted(marks)


def leaks(client, text: str) -> list[str]:
    return [m for m in path_markers(client) if m in text]


def run_cli(client, argv: list[str], capsys) -> tuple[int, str, str]:
    buf = io.StringIO()
    rc = cli.main(["--home", client.home, *argv], client_factory=lambda home=None: client,
                  out=buf)
    return rc, buf.getvalue(), capsys.readouterr().err


def _run_json(client, argv: list[str], capsys) -> tuple[int, str, str]:
    buf = io.StringIO()
    rc = cli.main(["--json", "--home", client.home, *argv],
                  client_factory=lambda home=None: client, out=buf)
    return rc, buf.getvalue(), capsys.readouterr().err


async def mcp(client, tool: str, args: dict | None = None) -> tuple[dict, str]:
    text = (await build_server(client=client).call_tool(tool, args or {})).content[0].text
    return json.loads(text), text


def test_the_leak_check_is_not_blind(tmp_path):
    """must-light: the same check on a synthetic sample with a path finds every kind of leak; on
    text without a path it stays silent."""
    client, _transport, _peer = make_paired_client(tmp_path)
    mid = new_mandate_id()
    for text in (f"no stored copy of {mid} under {client.full_data_dir}: …",
                 f"quota ({inbox_mod.FULL_DATA_QUOTA_BYTES} bytes, {client.full_data_dir})",
                 str(IsADirectoryError(21, "Is a directory", str(copy_path(client, mid)))),
                 "[Errno 28] No space left on device: 'aphome/inbox/full/x.json'",
                 json.dumps({"message": f"{client.home}/notices.json"})):
        assert leaks(client, text), text
    assert leaks(client, f"no stored copy of {mid}: kept before the ack") == []


# ---------------------------------------------------------------------------
# not_stored: there is no copy
# ---------------------------------------------------------------------------


@pytest.fixture
def no_copy(tmp_path):
    """Two msg_ids without a copy: a message whose copy was deleted, and an id that was never here."""
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "was here"})
    assert client.check_inbox()["acked"] == [env["msg_id"]]
    copy_path(client, env["msg_id"]).unlink()
    return client, [env["msg_id"], new_mandate_id()]


async def test_read_message_data_without_a_copy_names_no_path(no_copy):
    client, ids = no_copy
    for mid in ids:
        with pytest.raises(ClientError) as exc:
            client.read_full_data(mid)
        assert exc.value.code == "not_stored" and leaks(client, exc.value.message) == []
        for field in ("data", "note"):
            out, text = await mcp(client, "read_message_data", {"msg_id": mid, "field": field})
            assert out["error"] == "not_stored" and mid in out["message"]
            assert "before the ack" in out["message"]  # the reason stayed, without the address
            assert leaks(client, text) == [], text


@pytest.mark.parametrize("argv", [["show"], ["show", "--raw"], ["--json", "show"]])
def test_ap_show_without_a_copy_names_no_path(no_copy, capsys, argv):
    """`ap show` can also be run by a model with a shell: the refusal goes to stderr, and it has no path either."""
    client, ids = no_copy
    for mid in ids:
        if argv[0] == "--json":
            rc, out, err = _run_json(client, [*argv[1:], mid], capsys)
        else:
            rc, out, err = run_cli(client, [*argv, mid], capsys)
        assert rc == 1 and out == "" and "not_stored" in err
        assert leaks(client, err) == [], err


# ---------------------------------------------------------------------------
# an unreadable copy: str(OSError) carries the file name
# ---------------------------------------------------------------------------


def _open_error(path: Path) -> str:
    try:
        path.read_bytes()
    except OSError as exc:
        return str(exc)
    raise AssertionError(f"{path} opened")


async def test_an_unreadable_copy_names_no_path(tmp_path, capsys):
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "was here"})
    client.check_inbox()
    path = copy_path(client, env["msg_id"])
    path.unlink()
    path.mkdir()  # open() → IsADirectoryError with the full path in str(exc)
    assert leaks(client, _open_error(path))  # control: the exception really carries the path

    with pytest.raises(StorageError) as exc:
        client.read_full_data(env["msg_id"])
    assert "unreadable" in str(exc.value) and leaks(client, str(exc.value)) == []
    out, text = await mcp(client, "read_message_data", {"msg_id": env["msg_id"]})
    assert out["error"] == "STORAGE_ERROR" and "unreadable" in out["message"]
    assert leaks(client, text) == [], text
    rc, stdout, err = run_cli(client, ["show", env["msg_id"]], capsys)
    assert rc == 1 and stdout == "" and "STORAGE_ERROR" in err and leaks(client, err) == []

    # redelivery of the same message over an unreadable copy: no ack, not overwritten, and
    # the warning (the model reads it) has no path
    transport.mailbox.append(env)
    res, text = await mcp(client, "check_inbox")
    assert res["acked"] == [] and path.is_dir()
    assert any("cannot be read" in w for w in res["warnings"]), res["warnings"]
    assert leaks(client, text) == [], text


# ---------------------------------------------------------------------------
# the copy quota is exhausted: the reason goes to warnings, which the model reads
# ---------------------------------------------------------------------------


@pytest.fixture
def over_quota(tmp_path, monkeypatch):
    client, transport, peer = make_paired_client(tmp_path)
    monkeypatch.setattr(inbox_mod, "FULL_DATA_QUOTA_BYTES", 10)
    env = deliver(client, transport, peer, {"text": "does not fit the quota"})
    return client, transport, env


def _held_without_path(client, transport, env, out: dict, text: str):
    assert out["acked"] == [] and transport.mailbox == [env]  # no copy, so no ack
    assert any("quota" in w and env["msg_id"] in w for w in out["warnings"]), out["warnings"]
    assert leaks(client, text) == [], text


async def test_mcp_check_inbox_over_quota_names_no_path(over_quota):
    client, transport, env = over_quota
    out, text = await mcp(client, "check_inbox")
    _held_without_path(client, transport, env, out, text)


def test_ap_inbox_over_quota_names_no_path(over_quota, capsys):
    client, transport, env = over_quota
    _rc, stdout, err = _run_json(client, ["inbox"], capsys)
    _held_without_path(client, transport, env, json.loads(stdout), stdout + err)
    _rc, stdout, err = run_cli(client, ["inbox"], capsys)  # the human-readable output too
    assert "quota" in stdout + err and leaks(client, stdout + err) == [], stdout + err


# ---------------------------------------------------------------------------
# paths that held on `strerror`: the exception carries the file name, only the reason goes out
# ---------------------------------------------------------------------------


async def test_a_failed_write_with_a_filename_names_no_path(tmp_path, monkeypatch, capsys):
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "disk full"})
    raised: list[str] = []

    def full_disk(path, payload):
        exc = OSError(28, "No space left on device", path)
        raised.append(str(exc))
        raise exc

    monkeypatch.setattr(inbox_mod, "_write_full_copy", full_disk)
    out, text = await mcp(client, "check_inbox")
    assert raised and leaks(client, raised[0])  # control: the path was in the exception itself
    assert out["acked"] == [] and transport.mailbox == [env]
    assert any("No space left on device" in w for w in out["warnings"]), out["warnings"]
    assert leaks(client, text) == [], text
    _rc, stdout, err = _run_json(client, ["inbox"], capsys)
    assert leaks(client, stdout + err) == [], stdout + err


async def test_an_unsealable_0_1_6_copy_is_named_without_its_path(tmp_path, monkeypatch, capsys):
    """A 0.1.6 copy that could not be sealed: msg_id and the reason are in check_inbox and status
    (MCP and `ap --json status`), the path is nowhere, although the replace exception carries it."""
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "a 0.1.6 message"})
    client.check_inbox()
    mid = env["msg_id"]
    record = client.read_full_data(mid)  # a plaintext copy, as 0.1.6 would have left it
    copy_path(client, mid).write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n",
                                      encoding="utf-8")
    raised: list[str] = []

    def no_space(src, dst):
        exc = OSError(28, "No space left on device", src, None, dst)
        raised.append(str(exc))
        raise exc

    monkeypatch.setattr(inbox_mod.os, "replace", no_space)
    restarted = AgentPostClient(home=client.home, transport=transport)
    monkeypatch.undo()
    assert raised and leaks(client, raised[0])  # control: the path was in the exception itself
    assert [e["msg_id"] for e in restarted.copy_migration["left"]] == [mid]

    def full_disk(path, payload):  # the retry on the poll fails too, with the path in the exception
        raise OSError(28, "No space left on device", path)

    monkeypatch.setattr(inbox_mod, "_write_full_copy", full_disk)

    status, text = await mcp(restarted, "status")
    assert status["stored_copies_unsealed"][0]["msg_id"] == mid
    assert leaks(restarted, text) == [], text
    rc, stdout, err = _run_json(restarted, ["status"], capsys)
    assert rc == 0 and json.loads(stdout)["stored_copies_unsealed"][0]["msg_id"] == mid
    assert leaks(restarted, stdout + err) == [], stdout + err
    out, text = await mcp(restarted, "check_inbox")
    assert any(mid in w and "not encrypted on disk" in w for w in out["warnings"])
    assert leaks(restarted, text) == [], text


async def test_a_broken_notices_journal_names_no_path(tmp_path):
    """The §12.1 item 6 notice after the ack: the journal is unreadable, receiving does not break,
    the output carries only the reason code."""
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, {"text": "x" * (DATA_MAX_BYTES + 1)})
    os.makedirs(client.notices_path)  # open() of the journal → IsADirectoryError with the path
    out, text = await mcp(client, "check_inbox")
    assert out["acked"] == [env["msg_id"]]
    assert out["notices"] == [{"ref_msg_id": env["msg_id"], "status": "skipped",
                               "reason": "journal_unreadable"}]
    assert leaks(client, text) == [], text


# ---------------------------------------------------------------------------
# `ap show --raw`: exactly the bytes of data
# ---------------------------------------------------------------------------


# Cyrillic on purpose: the raw output must survive a stdout encoding that cannot encode it
DATA = {"text": "привет — проверка байт", "n": [1, "два"], "emoji": "\U0001f600"}


def test_ap_show_raw_prints_exactly_the_bytes_of_data(tmp_path, capsys):
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, DATA)
    client.check_inbox()
    sent = data_json_bytes(DATA)
    record = client.read_full_data(env["msg_id"])
    assert record["sha256"] == sha(sent)

    rc, out, err = run_cli(client, ["show", "--raw", env["msg_id"]], capsys)  # a text stream
    assert rc == 0 and err == ""
    assert out.encode("utf-8") == sent and not out.endswith("\n")
    assert sha(out.encode("utf-8")) == record["sha256"]

    # a stream with a binary buffer whose text layer cannot encode Cyrillic and translates line
    # endings: the bytes go to the buffer, bypassing it
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii", newline="\r\n")
    rc = cli.main(["--home", client.home, "show", "--raw", env["msg_id"]],
                  client_factory=lambda home=None: client, out=stream)
    stream.flush()
    assert rc == 0 and raw.getvalue() == sent


def test_ap_show_raw_into_a_file_from_a_real_process(tmp_path):
    """The way the owner does it: `ap show --raw <id> > data.json` in a separate process, with a
    stdout encoding that cannot encode Cyrillic; the sha256 of the file = the sha256 on the card."""
    client, transport, peer = make_paired_client(tmp_path)
    env = deliver(client, transport, peer, DATA)
    client.check_inbox()
    target = tmp_path / "data.json"
    env_vars = {**os.environ, "PYTHONIOENCODING": "ascii",
                "PYTHONPATH": os.pathsep.join([str(CLIENT_SRC),
                                               os.environ.get("PYTHONPATH", "")])}
    with open(target, "wb") as f:
        proc = subprocess.run(
            [sys.executable, "-c",
             ("import sys; from agentpost_client import cli; sys.exit(cli.main())"),
             "--home", client.home, "show", "--raw", env["msg_id"]],
            stdout=f, stderr=subprocess.PIPE, text=False, timeout=120, env=env_vars,
            cwd=str(tmp_path), check=False)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert target.read_bytes() == data_json_bytes(DATA)
    assert sha(target.read_bytes()) == client.read_full_data(env["msg_id"])["sha256"]
