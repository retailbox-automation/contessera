"""store.py: config.json (§8.4) and AGENTPOST_HOME.

Contacts (contacts.json, TOFU §14.4) no longer live here. `agentpost_client.store` used to
hold its own independent ContactStore that the working path never used (MCP/CLI go through
`inbox.AgentPostClient` → `inbox.ContactsStore`). The duplicate was removed; its coverage
(pin/roundtrip/schema-version/atomic-write) moved, adapted to the canonical store, to
`client/tests/test_contacts_store.py` (which also covers compatibility with the old schema
of this file: pinned_at/last_seen)."""

import json
import os
import stat

import pytest

from agentpost_client.crypto.errors import StorageError
from agentpost_client.store import (
    Config,
    agentpost_home,
)


# ---------------------------------------------------------------------------
# AGENTPOST_HOME (§8.4)
# ---------------------------------------------------------------------------


def test_agentpost_home_respects_env(tmp_path, monkeypatch):
    home = tmp_path / "custom-home"
    monkeypatch.setenv("AGENTPOST_HOME", str(home))
    assert agentpost_home() == home
    assert home.is_dir()
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def test_agentpost_home_default_is_dot_agentpost(monkeypatch):
    monkeypatch.delenv("AGENTPOST_HOME", raising=False)
    assert str(agentpost_home(create=False)) == os.path.expanduser("~/.agentpost")


# ---------------------------------------------------------------------------
# Config (§8.4)
# ---------------------------------------------------------------------------


def test_config_roundtrip_with_home_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTPOST_HOME", str(tmp_path / "home"))
    cfg = Config(server_url="https://agentpost.example.org", handle="rb-agent")
    cfg.save()
    assert cfg.path == tmp_path / "home" / "config.json"
    assert stat.S_IMODE(cfg.path.stat().st_mode) == 0o600

    loaded = Config.load()
    assert loaded.server_url == "https://agentpost.example.org"
    assert loaded.handle == "rb-agent"


def test_config_load_missing_returns_none(tmp_path):
    assert Config.load(tmp_path / "absent.json") is None


def test_config_requires_server_url(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"schema_version": 1, "handle": "x"}))
    with pytest.raises(StorageError, match="server_url"):
        Config.load(path)


def test_config_unknown_schema_rejected(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"schema_version": 42, "server_url": "https://x.example"}))
    with pytest.raises(StorageError, match="schema_version"):
        Config.load(path)
