"""`ap register` survives a network failure: no traceback, no half-done state (0.1.5).

What exactly is fixed (reproduced by an agent `some-agent`):
`ap register` against a closed port → exit 1 and a 91-line traceback
(`TransportFailure: POST /v1/agents/register: ConnectError`), `identity.json` stayed on
disk, the next `ap status` returned 401 `agent_not_found`, and the owner could not tell
what had happened and what to do.

The root cause: the "transport error" lived in the client as two INDEPENDENT trees
(`inbox.TransportError` at the §7 level; `transport.http.TransportError`/`TransportFailure`,
which is what actually comes from the network), and `cli.main` caught only the first. This
checks the common base `errors.TransportErrorBase`, the retries on the idempotent path, and
that a half-done registration is named in words.

The network in these tests is real exactly where it is the subject of the check (a closed
port: live httpx against a live socket); other failures are fed through `httpx.MockTransport`
so as not to wait for timeouts.
"""

from __future__ import annotations

import io
import json
import socket

import httpx
import pytest
from agentpost_client import errors, inbox
from agentpost_client.cli import main
from agentpost_client.inbox import AgentPostClient
from agentpost_client.transport.http import (
    ApiResponseError,
    ProtocolViolation,
    TransportError,
    TransportFailure,
)
from agentpost_client.transport.sync_adapter import build_sync_transport

HANDLE = "some-agent"
AGENT_ID = "00000000-0000-4000-8000-000000000001"


# ---------------------------------------------------------------------------
# tooling
# ---------------------------------------------------------------------------


def _closed_port() -> int:
    """A port nobody is CERTAINLY listening on: take it and release it right away."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _mock_factory(handler):
    """transport_factory on top of httpx.MockTransport: the same client code, a stand-in network."""
    def factory(identity):
        return build_sync_transport(identity, transport=httpx.MockTransport(handler))
    return factory


def _ok_register(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/v1/agents/register":
        return httpx.Response(201, json={"handle": HANDLE, "agent_id": AGENT_ID,
                                         "created_at": "2026-09-12T00:00:00Z"})
    if request.url.path == "/v1/prekeys":
        return httpx.Response(200, json={"accepted": 50, "total_unused": 50})
    return httpx.Response(404, json={"error": "not_found", "message": "", "details": {}})


@pytest.fixture(autouse=True)
def no_real_waiting(monkeypatch):
    """Retries wait 1/2/4 s; the test has no need for those seven seconds, but it can see HOW LONG it waited."""
    slept: list[float] = []
    monkeypatch.setattr(inbox, "_sleep", slept.append)
    return slept


def _run_cli(argv, home, out=None):
    out = out if out is not None else io.StringIO()
    code = main(argv, client_factory=lambda **kw: AgentPostClient(home=str(home)), out=out)
    return code, out.getvalue()


# ---------------------------------------------------------------------------
# (b) one base class for both trees of transport errors
# ---------------------------------------------------------------------------


def test_both_transport_error_trees_share_one_base():
    """Exactly what was missing before 0.1.5: one `except` covers both the §7 level and the network."""
    assert issubclass(inbox.TransportError, errors.TransportErrorBase)
    assert issubclass(TransportError, errors.TransportErrorBase)
    for exc in (TransportFailure("POST /x: ConnectError"),
                ApiResponseError(403, "not_paired", "no pairing"),
                ProtocolViolation("non-JSON error body on HTTP 502", status_code=502),
                inbox.TransportError("agent_not_found", 401, "unknown agent")):
        assert isinstance(exc, errors.TransportErrorBase)
        assert isinstance(exc.error, str) and exc.error  # there is always a code, no getattr needed
        assert isinstance(exc.message, str)


def test_only_a_missing_answer_is_transient():
    """`transient` = "there was no answer". A §7 refusal is not transient: a retry returns the same thing."""
    assert TransportFailure("POST /x: ConnectTimeout").transient is True
    assert ApiResponseError(409, "handle_taken", "taken").transient is False
    assert inbox.TransportError("handle_taken", 409, "taken").transient is False


# ---------------------------------------------------------------------------
# (a) a network failure on register: one line instead of a traceback
# ---------------------------------------------------------------------------


def test_register_against_a_closed_port_prints_one_line_not_a_traceback(tmp_path, capsys):
    """The exact reproduction: live httpx against a closed port."""
    port = _closed_port()
    code, out = _run_cli(["register", HANDLE, "--server", f"http://127.0.0.1:{port}"], tmp_path)

    err = capsys.readouterr().err
    assert code == 1
    assert out == ""
    assert "the server did not respond" in err
    assert "retry `ap register`" in err
    assert "Traceback (most recent call last)" not in err
    assert err.count("\n") <= 2, err  # one refusal line + one hint line


def test_register_connect_timeout_says_the_same_and_names_debug(tmp_path, capsys):
    def handler(request):
        raise httpx.ConnectTimeout("timed out", request=request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    code = main(["register", HANDLE, "--server", "https://api.contessera.ai"],
                client_factory=lambda **kw: client, out=io.StringIO())

    err = capsys.readouterr().err
    assert code == 1
    assert "the server did not respond" in err
    assert "ConnectTimeout" in err  # what exactly happened is in the hint, not in a traceback
    assert "ap --debug register" in err
    assert "Traceback" not in err


def test_debug_flag_prints_the_traceback(tmp_path, capsys):
    def handler(request):
        raise httpx.ConnectTimeout("timed out", request=request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    code = main(["--debug", "register", HANDLE, "--server", "https://api.contessera.ai"],
                client_factory=lambda **kw: client, out=io.StringIO())

    err = capsys.readouterr().err
    assert code == 1
    assert "Traceback (most recent call last)" in err
    assert "TransportFailure" in err


def test_json_mode_keeps_stdout_empty_and_marks_the_failure_transient(tmp_path, capsys):
    """`--json`: the refusal object goes to stderr, stdout is empty.

    This is the guarantee for cron: `ap --json status | json.load(…).get("pending_messages", 0)`
    must not parse "server unavailable" as "zero messages".
    """
    def handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    out = io.StringIO()
    code = main(["--json", "register", HANDLE, "--server", "https://api.contessera.ai"],
                client_factory=lambda **kw: client, out=out)

    assert code == 1
    assert out.getvalue() == ""
    payload = json.loads(capsys.readouterr().err)
    assert payload["error"] == "transport_failure"
    assert payload["transient"] is True
    assert "retry `ap register`" in payload["message"]
    assert "ConnectError" in payload["detail"]


def test_status_over_a_dead_network_keeps_stdout_empty(tmp_path, capsys):
    """The same guard on `status`: a network failure does NOT turn into successful JSON.

    A live consumer is the mailbox poller: it reads stdout and understands from empty output
    that the state is unknown. Returning `{"error": …}` here would hand it the default
    `pending_messages`, that is "no messages" on a server that is down.
    """
    def handler(request):
        if request.url.path == "/v1/agents/register":
            return _ok_register(request)
        if request.url.path == "/v1/prekeys":
            return _ok_register(request)
        raise httpx.ConnectError("connection refused", request=request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    client.register(HANDLE, "https://api.contessera.ai")
    capsys.readouterr()

    out = io.StringIO()
    code = main(["--json", "status"], client_factory=lambda **kw: client, out=out)

    assert code == 1
    assert out.getvalue() == ""
    assert json.loads(capsys.readouterr().err)["error"] == "transport_failure"


# ---------------------------------------------------------------------------
# (d) retries on the idempotent path
# ---------------------------------------------------------------------------


def test_register_retries_three_times_with_1_2_4_second_backoff(tmp_path, no_real_waiting):
    calls: list[str] = []

    def handler(request):
        calls.append(request.url.path)
        raise httpx.ConnectError("connection refused", request=request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    with pytest.raises(TransportFailure):
        client.register(HANDLE, "https://api.contessera.ai")

    assert calls == ["/v1/agents/register"] * 4  # the first attempt + three retries
    assert no_real_waiting == [1.0, 2.0, 4.0]


def test_register_recovers_after_a_5xx(tmp_path, no_real_waiting):
    """A 5xx from a proxy does NOT come in the §7 format, and it still must be a reason to retry."""
    attempts = {"n": 0}

    def handler(request):
        if request.url.path == "/v1/agents/register":
            attempts["n"] += 1
            if attempts["n"] == 1:
                return httpx.Response(502, text="<html>bad gateway</html>")
            if attempts["n"] == 2:
                return httpx.Response(503, json={"error": "unavailable", "message": "restarting",
                                                 "details": {}})
        return _ok_register(request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    result = client.register(HANDLE, "https://api.contessera.ai")

    assert attempts["n"] == 3
    assert result["agent_id"] == AGENT_ID
    assert result["prekeys_uploaded"] == 50
    assert no_real_waiting == [1.0, 2.0]  # the fourth attempt was not needed


def test_a_4xx_refusal_is_not_retried(tmp_path, no_real_waiting):
    """`handle_taken` will not change on a retry; there is no point waiting seven seconds for the same refusal."""
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(409, json={"error": "handle_taken", "message": "taken",
                                         "details": {"suggestions": ["a1", "a2", "a3"]}})

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    with pytest.raises(ApiResponseError) as exc:
        client.register(HANDLE, "https://api.contessera.ai")

    assert exc.value.error == "handle_taken"
    assert calls["n"] == 1
    assert no_real_waiting == []


def test_repeated_register_reuses_the_same_keys(tmp_path):
    """Idempotence (§4.4): a retry sends THE SAME two keys and does not generate new ones."""
    seen: list[dict] = []

    def handler(request):
        if request.url.path == "/v1/agents/register":
            seen.append(json.loads(request.content))
        return _ok_register(request)

    factory = _mock_factory(handler)
    first = AgentPostClient(home=str(tmp_path), transport_factory=factory)
    first.register(HANDLE, "https://api.contessera.ai")
    identity_bytes = (tmp_path / "identity.json").read_bytes()

    second = AgentPostClient(home=str(tmp_path), transport_factory=factory)
    second.register()  # no arguments: the handle and the server are already on disk

    assert len(seen) == 2 and seen[0] == seen[1]
    assert (tmp_path / "identity.json").read_bytes() == identity_bytes


def test_register_after_a_failed_attempt_reuses_the_keys_left_on_disk(tmp_path):
    """Keys saved before a failed request are not garbage, they are the only copy.

    The server may have created the record and lost the answer; generating a new pair would mean
    getting `handle_taken` on your own handle forever.
    """
    state = {"fail": True}
    seen: list[dict] = []

    def handler(request):
        if request.url.path == "/v1/agents/register":
            if state["fail"]:
                raise httpx.ConnectError("connection refused", request=request)
            seen.append(json.loads(request.content))
        return _ok_register(request)

    factory = _mock_factory(handler)
    failed = AgentPostClient(home=str(tmp_path), transport_factory=factory)
    with pytest.raises(TransportFailure):
        failed.register(HANDLE, "https://api.contessera.ai")
    saved = json.loads((tmp_path / "identity.json").read_text(encoding="utf-8"))

    state["fail"] = False
    retry = AgentPostClient(home=str(tmp_path), transport_factory=factory)
    result = retry.register()

    assert result["agent_id"] == AGENT_ID
    assert json.loads((tmp_path / "identity.json").read_text(encoding="utf-8")) == saved
    assert seen[0]["ed25519_pk"] == saved["identity_sign_pk"]


def test_a_failed_prekey_upload_is_retried_by_the_next_register(tmp_path):
    """Rolling back a prekey batch must work against a REAL transport.

    Before 0.1.5 there was an `except` for the API level only: a live network failure left the
    batch in `prekeys.json`, the next `register` saw a non-empty store and never tried to upload
    it again, so the agent stayed with zero prekeys on the server forever.
    """
    state = {"prekeys_fail": True}
    uploaded: list[int] = []

    def handler(request):
        if request.url.path == "/v1/prekeys":
            if state["prekeys_fail"]:
                raise httpx.ConnectError("connection refused", request=request)
            uploaded.append(len(json.loads(request.content)["prekeys"]))
        return _ok_register(request)

    factory = _mock_factory(handler)
    first = AgentPostClient(home=str(tmp_path), transport_factory=factory)
    with pytest.raises(TransportFailure):
        first.register(HANDLE, "https://api.contessera.ai")
    assert first.prekeys.prekeys == [], "a failed upload must roll the batch back"

    state["prekeys_fail"] = False
    retry = AgentPostClient(home=str(tmp_path), transport_factory=factory)
    result = retry.register()

    assert uploaded == [50]
    assert result["prekeys_uploaded"] == 50


# ---------------------------------------------------------------------------
# (c) a half-done registration is named in words
# ---------------------------------------------------------------------------


def test_status_names_the_half_registration_instead_of_401(tmp_path, capsys):
    """Keys on disk, the server does not know the agent: `ap status` explains and advises
    repeating `ap register`, instead of 401 `agent_not_found` (and instead of a traceback)."""
    def handler(request):
        if request.url.path == "/v1/agents/register":
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(401, json={"error": "agent_not_found",
                                         "message": "unknown agent", "details": {}})

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    with pytest.raises(TransportFailure):
        client.register(HANDLE, "https://api.contessera.ai")
    assert (tmp_path / "identity.json").is_file()
    assert not (tmp_path / "config.json").exists(), "the server did not confirm, so there must be no marker"

    out = io.StringIO()
    code = main(["--json", "status"], client_factory=lambda **kw: client, out=out)

    assert code == 1  # a script must see the refusal in the exit code
    payload = json.loads(out.getvalue())  # this is a RESULT (with an error field), not an exception
    assert payload["registration"]["state"] == "incomplete"
    assert payload["error"] == "registration_incomplete"
    assert "repeat `ap register`" in payload["message"]
    assert payload["handle"] == HANDLE  # the local facts are in place
    assert payload["server_unused_prekeys"] is None
    capsys.readouterr()


def test_status_reports_a_confirmed_registration_and_the_server_prekey_count(tmp_path):
    """The normal case: the confirmation marker is written, the prekey count was read from the server.

    The count is read both as `unused` (the §6.3 shape) and as `remaining` (the shape of the
    synchronous adapter); otherwise the field would stay None for a live client and a live server.
    """
    def handler(request):
        if request.url.path == "/v1/prekeys/count":
            return httpx.Response(200, json={"unused": 42})
        if request.url.path == "/v1/messages":
            return httpx.Response(200, json={"messages": [], "count": 0,
                                             "limit": 200, "offset": 0})
        return _ok_register(request)

    client = AgentPostClient(home=str(tmp_path), transport_factory=_mock_factory(handler))
    client.register(HANDLE, "https://api.contessera.ai")

    assert client.registration_confirmed is True
    marker = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert marker["handle"] == HANDLE and marker["registered_at"]

    status = client.status()
    assert status["registration"]["state"] == "confirmed"
    assert status["server_unused_prekeys"] == 42
    assert status["pending_messages"] == 0
    assert "error" not in status


def test_status_says_unconfirmed_when_nothing_has_ever_answered(tmp_path):
    """Neither a marker nor a server answer: the state is named honestly, but it is not a refusal;
    there is no top-level `error`, the exit code is 0."""
    client, *_ = _client_without_marker(tmp_path)
    status = client.status()

    assert status["registration"]["state"] == "unconfirmed"
    assert "repeat `ap register`" in status["registration"]["message"]
    assert "error" not in status


def _client_without_marker(tmp_path):
    """A client with an identity, but without config.json and with a transport that stays silent API-style."""
    from apclient_testkit import make_paired_client

    client, transport, peer = make_paired_client(tmp_path)

    def boom(*_a, **_kw):
        raise inbox.TransportError("service_unavailable", 503, "nope")

    transport.prekeys_count = boom
    transport.get_messages = boom
    return client, transport, peer
