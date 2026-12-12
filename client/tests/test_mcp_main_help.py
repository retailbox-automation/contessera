"""Terminal help and version output do not contaminate the MCP stdio stream."""

import io
import json
import re

import pytest

from agentpost_client import __version__, mcp_server


class _FakeServer:
    def __init__(self, calls):
        self.calls = calls

    def run(self, transport):
        self.calls.append(transport)


class _Stdin(io.StringIO):
    def __init__(self, tty: bool):
        super().__init__("")
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.fixture()
def runs(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(mcp_server, "build_server", lambda *a, **k: _FakeServer(calls))
    return calls


@pytest.mark.parametrize("argv", [["--help"], ["-h"]])
def test_help_prints_the_hint_and_never_starts_the_server(runs, capsys, argv):
    with pytest.raises(SystemExit) as ei:
        mcp_server.main(argv, stdin=_Stdin(tty=False))
    assert ei.value.code == 0
    assert runs == []
    out = capsys.readouterr().out
    assert "MCP server" in out
    assert "ap --help" in out


def test_terminal_without_arguments_prints_the_hint_instead_of_hanging(runs, capsys):
    with pytest.raises(SystemExit) as ei:
        mcp_server.main([], stdin=_Stdin(tty=True))
    assert ei.value.code == 0
    assert runs == []
    assert "MCP server" in capsys.readouterr().out


def test_hint_carries_a_working_mcp_config_block_and_the_echo_check(runs, capsys):
    with pytest.raises(SystemExit):
        mcp_server.main(["--help"], stdin=_Stdin(tty=False))
    out = capsys.readouterr().out
    block = re.search(r"(\{\s*\"mcpServers\".*?\n\})", out, re.S)
    assert block, out
    cfg = json.loads(block.group(1))
    server = next(iter(cfg["mcpServers"].values()))
    assert server["command"] == "uvx" and "contessera" in server["args"]
    # These commands are the echo onboarding check.
    assert "https://api.contessera.ai/echo/invite" in out
    assert "ap accept" in out and "ap send contessera-echo" in out and "ap inbox" in out


def test_version_prints_the_package_version(runs, capsys):
    with pytest.raises(SystemExit) as ei:
        mcp_server.main(["--version"], stdin=_Stdin(tty=True))
    assert ei.value.code == 0
    assert runs == []
    assert capsys.readouterr().out.strip().endswith(__version__)


def test_mcp_client_launch_runs_the_server_and_prints_nothing(runs, capsys):
    mcp_server.main([], stdin=_Stdin(tty=False))
    assert runs == ["stdio"]
    captured = capsys.readouterr()
    assert captured.out == ""


def test_unknown_arguments_in_a_terminal_print_the_hint(runs, capsys):
    """Print help and return 2 for an unknown terminal argument."""
    with pytest.raises(SystemExit) as ei:
        mcp_server.main(["--hepl"], stdin=_Stdin(tty=True))
    assert ei.value.code == 2
    assert runs == []
    assert "MCP server" in capsys.readouterr().err


def test_unknown_arguments_from_an_mcp_client_keep_the_server(runs, capsys):
    """Allow wrapper arguments on piped stdin without writing help to stdout."""
    mcp_server.main(["--some-wrapper-flag"], stdin=_Stdin(tty=False))
    assert runs == ["stdio"]
    assert capsys.readouterr().out == ""
