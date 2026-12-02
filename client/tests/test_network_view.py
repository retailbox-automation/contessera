"""The owner's own network on the client (§6.14, release 0.1.4): `network()`, `ap network [--html]`,
the `my_network` MCP tool and a self-contained HTML page.

The page is drawn from the answer of an UNTRUSTED server (§17.2 "pairing trusts the server"):
handles and timestamps arrive over the network, so nothing unescaped may reach the HTML, and
the page must open without a single network request. Otherwise the "network dashboard" becomes
a channel for running someone else's text in the owner's browser.
"""

import json

import pytest

from agentpost_client.cli import main
from agentpost_client.inbox import ClientError
from agentpost_client.network_html import render_network_html
from agentpost_client.mcp_server import build_server

from apclient_testkit import PEER_HANDLE, make_paired_client

XSS_HANDLE = '<script>alert("pwn")</script>'


def _run(client, argv):
    import io

    out = io.StringIO()
    code = main(argv, client_factory=lambda **kw: client, out=out)
    return code, out.getvalue()


def _payload(result) -> dict:
    assert result.is_error is False
    return json.loads(result.content[0].text)


# ---------- client method ----------


def test_network_marks_contacts_with_the_local_verification_state(tmp_path):
    """The server does not and cannot know about safety number verification (§13): the
    verified flag comes from contacts.json, not from the server's answer."""
    client, transport, _peer = make_paired_client(tmp_path)  # the owner has already verified the peer
    transport.network_payload["contacts"].append(
        {"handle": "stranger-agent", "established_at": "2026-09-08T10:00:00Z",
         "last_activity_at": "2026-09-08T10:00:00Z", "messages_sent": 0,
         "messages_received": 0, "last_message_at": None})

    out = client.network()

    by_handle = {c["handle"]: c for c in out["contacts"]}
    assert by_handle[PEER_HANDLE]["verified"] is True
    assert by_handle[PEER_HANDLE]["messages_sent"] == 2  # server metadata as is
    # the pair exists on the server but there is no local pin: "not verified", not "verified by default"
    assert by_handle["stranger-agent"]["verified"] is False
    assert by_handle["stranger-agent"]["untrusted"] is False


class LegacyTransport:
    """A release 0.1.3 transport: by construction it has no network() method."""

    def get_messages(self, limit: int = 50, offset: int = 0) -> dict:
        return {"messages": [], "count": 0, "limit": limit, "offset": offset}


def test_network_on_a_transport_without_the_endpoint_fails_cleanly(tmp_path):
    """A 0.1.4 client next to an old transport must name the reason in words,
    not crash with AttributeError in the middle of a command."""
    client, _transport, _peer = make_paired_client(tmp_path)
    client._transport = LegacyTransport()

    with pytest.raises(ClientError) as exc:
        client.network()
    assert exc.value.code == "unsupported_by_transport"


# ---------- HTML ----------


def test_html_escapes_a_hostile_handle_and_never_renders_it_as_markup(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    transport.network_payload["contacts"].append(
        {"handle": XSS_HANDLE, "established_at": '"><img>', "last_activity_at": "x",
         "messages_sent": 0, "messages_received": 0, "last_message_at": None})

    html = render_network_html(client.network())

    assert "<script>" not in html and "</script>" not in html
    assert "<img>" not in html
    assert "&lt;script&gt;" in html  # the owner sees it, but as text, not as markup
    assert "&quot;&gt;&lt;img&gt;" in html


def test_html_is_self_contained_and_loads_nothing_from_the_network(tmp_path):
    client, _transport, _peer = make_paired_client(tmp_path)

    html = render_network_html(client.network())

    assert html.startswith("<!doctype html>")
    assert "<svg" in html and "<style>" in html  # diagram and styles are inline
    for token in ("http://", "https://", "src=", "href=", "@import", "url(", "<iframe"):
        assert token not in html, token


def test_html_shows_the_owner_at_the_centre_and_the_counters_next_to_contacts(tmp_path):
    client, _transport, _peer = make_paired_client(tmp_path)

    html = render_network_html(client.network())

    assert "our-agent" in html and PEER_HANDLE in html
    assert "↑2" in html and "↓1" in html  # outgoing/incoming counts of the pair from the fixture
    assert "not verified" in html or "verified" in html  # legend of the pin state


def test_html_says_where_the_numbers_come_from(tmp_path):
    """§17.1/§17.2 honesty on the page itself: the server sees metadata but not
    content, and the counters started with the release, not "for all time"."""
    client, _transport, _peer = make_paired_client(tmp_path)

    html = render_network_html(client.network())

    assert "cannot see message content" in html
    assert "0.1.4" in html  # the counters started with the release, not "for all time"


def test_html_survives_a_server_answer_with_missing_and_wrong_typed_fields(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    transport.network_payload = {"self": {}, "contacts": [{"handle": "ok-agent"},
                                                          {"messages_sent": "not a number"}]}

    html = render_network_html(client.network())

    assert "ok-agent" in html
    assert "not a number" not in html  # garbage in a numeric field is shown as zero, not as is


# ---------- CLI ----------


def test_cli_network_json_carries_the_server_payload(tmp_path):
    client, _transport, _peer = make_paired_client(tmp_path)

    code, out = _run(client, ["--json", "network"])

    assert code == 0
    parsed = json.loads(out)
    assert parsed["self"]["handle"] == "our-agent"
    assert parsed["contacts"][0]["handle"] == PEER_HANDLE
    assert parsed["contacts"][0]["verified"] is True


def test_cli_network_human_output_is_a_table(tmp_path):
    client, _transport, _peer = make_paired_client(tmp_path)

    code, out = _run(client, ["network"])

    assert code == 0
    assert PEER_HANDLE in out and "verified" in out
    assert "sent" in out and "received" in out


def test_cli_network_html_writes_the_file_and_reports_its_path(tmp_path):
    client, _transport, _peer = make_paired_client(tmp_path)
    target = tmp_path / "network.html"

    code, out = _run(client, ["--json", "network", "--html", str(target)])

    assert code == 0
    assert json.loads(out)["html_path"] == str(target)
    assert target.is_file()
    assert PEER_HANDLE in target.read_text(encoding="utf-8")
    assert target.stat().st_mode & 0o777 == 0o600


# ---------- MCP ----------


async def test_my_network_tool_returns_the_network(tmp_path):
    client, _transport, _peer = make_paired_client(tmp_path)
    srv = build_server(client=client)

    out = _payload(await srv.call_tool("my_network", {}))

    assert out["self"]["handle"] == "our-agent"
    assert out["contacts"][0]["handle"] == PEER_HANDLE
    assert "html_path" not in out  # no file is created unless asked for


async def test_my_network_tool_writes_the_page_only_where_the_client_decides(tmp_path):
    """The CLIENT picks the file path (inside AGENTPOST_HOME), not the model: the tool has
    no path parameter, otherwise the MCP server would become a primitive for writing anywhere on disk."""
    client, _transport, _peer = make_paired_client(tmp_path)
    srv = build_server(client=client)

    tools = {t.name: t for t in await srv.list_tools()}
    assert "html_path" not in json.dumps(tools["my_network"].input_schema)
    assert set(tools["my_network"].input_schema.get("properties", {})) == {"html"}

    out = _payload(await srv.call_tool("my_network", {"html": True}))

    assert out["html_path"].startswith(client.home)
    with open(out["html_path"], encoding="utf-8") as f:
        assert PEER_HANDLE in f.read()
