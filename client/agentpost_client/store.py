"""Local client state: configuration (§8.4).

- `~/.agentpost/config.json`: server_url, handle (spec §8.4).
- The directory can be overridden with AGENTPOST_HOME; writes are atomic (tmp+rename),
  mode 0600, the same as identity.json/prekeys.json (§8.1).

Contacts (TOFU pins §14.4, ~/.agentpost/contacts.json) live in `agentpost_client.inbox`
(ContactsStore/Contact), the only contact store. `inbox.ContactsStore.load()` also reads
the schema of an older, removed duplicate store (pinned_at/last_seen instead of
established_at/last_activity_at) for backward compatibility; it is not a second writer.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .crypto.errors import StorageError
from .crypto.keys import _write_private_json

CONFIG_SCHEMA_VERSION = 1

DEFAULT_HOME = "~/.agentpost"


def agentpost_home(create: bool = True) -> Path:
    """Client state directory: $AGENTPOST_HOME or ~/.agentpost (§8.4)."""
    home = Path(os.environ.get("AGENTPOST_HOME") or DEFAULT_HOME).expanduser()
    if create:
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
    return home


def _load_json(path: Path, max_schema: int, what: str) -> dict | None:
    if not path.exists():
        return None
    with open(path, encoding="utf-8") as f:
        obj = json.load(f)
    schema_version = obj.get("schema_version")
    # same principle as §8.1: an unknown (higher) schema_version is an explicit refusal
    if not isinstance(schema_version, int) or schema_version > max_schema:
        raise StorageError(f"unknown {what} schema_version: {schema_version!r}")
    return obj


# ---------------------------------------------------------------------------
# Configuration (§8.4)
# ---------------------------------------------------------------------------


@dataclass
class Config:
    """config.json: server_url (the only transport configuration point, §4.1), handle."""

    server_url: str
    handle: str = ""
    path: Path = field(default=None, compare=False)  # type: ignore[assignment]

    FILENAME = "config.json"

    def __post_init__(self) -> None:
        if self.path is None:
            self.path = agentpost_home() / self.FILENAME

    def save(self) -> None:
        _write_private_json(
            str(self.path),
            {
                "schema_version": CONFIG_SCHEMA_VERSION,
                "server_url": self.server_url,
                "handle": self.handle,
            },
        )

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Config | None":
        target = Path(path) if path is not None else agentpost_home() / cls.FILENAME
        obj = _load_json(target, CONFIG_SCHEMA_VERSION, "config.json")
        if obj is None:
            return None
        if not isinstance(obj.get("server_url"), str) or not obj["server_url"]:
            raise StorageError("config.json missing required field: server_url")
        return cls(server_url=obj["server_url"], handle=obj.get("handle", ""), path=target)
