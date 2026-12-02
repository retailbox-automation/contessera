"""Local conftest for client/tests: makes the client/agentpost_client package importable
without installing the project (pip install -e is not a prerequisite for running the tests)."""

import sys

import pytest
from pathlib import Path

CLIENT_DIR = str(Path(__file__).resolve().parent.parent)
if CLIENT_DIR not in sys.path:
    sys.path.insert(0, CLIENT_DIR)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(autouse=True)
def _no_real_browser(monkeypatch):
    """The confirmation page opens in the owner's system browser. In tests it must NEVER do
    that (otherwise a test run opens tabs on the developer's machine): the opener is replaced
    with a fake that only records the address and answers "no browser", and
    AGENTPOST_NO_BROWSER is set as a second belt in case the replacement did not work. A test
    that needs a "browser" passes its own opener explicitly (client.page_opener / opener=)."""
    monkeypatch.setenv("AGENTPOST_NO_BROWSER", "1")  # first: even if the import below fails
    try:
        import agentpost_client.confirm_page as confirm_page
    except ImportError:  # pragma: no cover — client older than 0.1.9
        return []
    calls: list[str] = []

    def _fake_open(url: str) -> bool:
        calls.append(url)
        return False

    monkeypatch.setattr(confirm_page, "open_in_browser", _fake_open)
    monkeypatch.setenv("AGENTPOST_NO_BROWSER", "1")
    return calls
