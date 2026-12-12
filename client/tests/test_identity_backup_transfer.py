"""A transfer copies an identity; both copies warn and the source records a marker."""

import io
import json

import pytest

from agentpost_client import cli
from agentpost_client.identity_backup import (
    CLONE_WARNING,
    TRANSFER_MARKER,
    export_identity,
    import_identity,
)
from agentpost_client.inbox import AgentPostClient

from apclient_testkit import make_paired_client

PASSPHRASE = "a synthetic passphrase not from a real user"


def test_export_marks_the_source_copy_and_the_marker_is_not_transferred(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    source = tmp_path / "aphome"
    backup = tmp_path / "backup.apid"
    result = export_identity(source, backup, PASSPHRASE)
    marker = json.loads((source / TRANSFER_MARKER).read_text(encoding="utf-8"))
    assert marker["exported_for_transfer"].endswith("Z")
    assert result["warning"] == CLONE_WARNING
    import_identity(backup, tmp_path / "restored", PASSPHRASE)
    assert not (tmp_path / "restored" / TRANSFER_MARKER).exists()


def test_source_copy_warns_on_every_later_start(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    export_identity(tmp_path / "aphome", tmp_path / "backup.apid", PASSPHRASE)
    later = AgentPostClient(home=client.home, transport=client._transport)
    status = later.status()
    assert CLONE_WARNING in status["warning"]
    inbox = later.check_inbox()
    assert any(CLONE_WARNING in w for w in inbox["warnings"])


def test_import_result_warns_to_stop_the_source_copy(tmp_path):
    make_paired_client(tmp_path)
    backup = tmp_path / "backup.apid"
    export_identity(tmp_path / "aphome", backup, PASSPHRASE)
    result = import_identity(backup, tmp_path / "restored", PASSPHRASE)
    assert result["warning"] == CLONE_WARNING


def test_cli_import_prints_the_warning(tmp_path, monkeypatch):
    make_paired_client(tmp_path)
    backup = tmp_path / "backup.apid"
    export_identity(tmp_path / "aphome", backup, PASSPHRASE)
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: PASSPHRASE)
    out = io.StringIO()
    code = cli.main(["--home", str(tmp_path / "restored"), "import-identity", str(backup)], out=out)
    assert code == 0
    printed = json.loads(out.getvalue())
    assert printed["status"] == "imported" and printed["warning"] == CLONE_WARNING


def test_fresh_home_without_export_has_no_warning(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    assert "warning" not in client.status()


@pytest.mark.parametrize("content", ["not json", "[]", '{"exported_for_transfer": 5}'])
def test_damaged_marker_still_warns(tmp_path, content):
    client, *_ = make_paired_client(tmp_path)
    (tmp_path / "aphome" / TRANSFER_MARKER).write_text(content, encoding="utf-8")
    later = AgentPostClient(home=client.home, transport=client._transport)
    assert CLONE_WARNING in later.status()["warning"]


def test_backup_only_export_sets_no_marker_and_no_warning(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    source = tmp_path / "aphome"
    backup = tmp_path / "backup.apid"
    result = export_identity(source, backup, PASSPHRASE, backup_only=True)
    assert "warning" not in result
    assert not (source / TRANSFER_MARKER).exists()
    later = AgentPostClient(home=client.home, transport=client._transport)
    assert "warning" not in later.status()
    import_identity(backup, tmp_path / "restored", PASSPHRASE)  # the backup remains recoverable


def test_cli_backup_only_flag(tmp_path, monkeypatch):
    make_paired_client(tmp_path)
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: PASSPHRASE)
    out = io.StringIO()
    code = cli.main(["--home", str(tmp_path / "aphome"), "export-identity", "--backup-only",
                     str(tmp_path / "backup.apid")], out=out)
    assert code == 0
    assert json.loads(out.getvalue()) == {"status": "exported"}
    assert not (tmp_path / "aphome" / TRANSFER_MARKER).exists()


def test_import_identity_has_no_backup_only_flag(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["--home", str(tmp_path / "x"), "import-identity", "--backup-only",
                  str(tmp_path / "b.apid")], out=io.StringIO())


def test_help_explains_transfer_versus_backup():
    text = cli._build_parser()._subparsers._group_actions[0].choices["export-identity"].format_help()
    assert "--backup-only" in text and "transfer.json" in text
