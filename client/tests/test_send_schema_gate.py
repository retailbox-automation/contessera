"""The format gate on SENDING + the typed mandate (mandate.v1) at the SDK level.

Why this exists: the client could validate `data` against a JSON Schema only on RECEIVE,
while `send()` accepted any JSON under any tag. A partner agent once sent a mandate in its own
structure under the `work_order.v1` tag, and there was nowhere to find out. Now:

- the pilot schemas (mandate.v1, receipt.v1) ship IN THE PACKAGE, so a fresh client knows the
  shape without {home}/schemas and without a trip to the server;
- `send()` with a KNOWN tag validates data BEFORE crypto and BEFORE the network: a mismatch is
  SCHEMA_MISMATCH and NOT A SINGLE network call;
- an unknown tag is still free (we do not narrow the protocol);
- `send_mandate()` builds the mandate itself (mandate_id/issued_at/issuer), checks it against
  the bundled schema and only then sends it.
"""

import json
import re
from pathlib import Path

import pytest

from agentpost_client.crypto import PrekeyStore, open_envelope
from agentpost_client.inbox import AgentPostClient, ClientError, compile_json_schema

from apclient_testkit import (
    OUR_HANDLE,
    PEER_HANDLE,
    make_paired_client,
    peer_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PUBLISHED_SCHEMAS = REPO_ROOT / "docs" / "schemas"
BUNDLED_SCHEMAS = REPO_ROOT / "client" / "agentpost_client" / "schemas"

STORY_URL = ("https://example.com/spec/"
             "Example-Story-Card-0123456789abcdef0123456789abcdef")
STORY_ID = "0123456789abcdef0123456789abcdef"

VALID_MANDATE = {
    "mandate_id": "0191f0a3-5c2e-7d10-8a4b-0f1e2d3c4b5a",
    "story_ref": STORY_ID,
    "story_url": STORY_URL,
    "title": "Example Story Card",
    "acceptance": ["The card is visible on the dashboard"],
    "frame": "Project Acme, branch dev, customer staging",
    "issued_at": "2026-09-08T14:05:00Z",
    "issuer": "acme-pm",
}


def _decrypt_sent(transport, client, peer, prekey=None):
    """Decrypt the last sent envelope as the RECIPIENT."""
    env = transport.sent[-1]
    plaintext, _reduced = open_envelope(
        env,
        pinned_sender_sign_pk=client.identity.sign_pk,
        identity_dh_sk=peer.dh_sk,
        prekey_lookup=lambda pid: prekey.sk if prekey and pid == prekey.prekey_id else None,
    )
    return env, plaintext


def _no_network(transport):
    """Replace the transport's network methods with traps: the gate must fire BEFORE them."""
    def boom(*_a, **_kw):
        raise AssertionError("network call must not happen when the schema gate rejects")

    transport.send_envelope = boom
    transport.get_bundle = boom


# ---------------------------------------------------------------------------
# The pilot schemas ship in the package
# ---------------------------------------------------------------------------


def test_fresh_client_knows_pilot_schemas_without_home_dir(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    assert not Path(client.schemas_dir).exists()  # there is no {home}/schemas at all
    assert "mandate.v1" in client.known_schemas
    assert "receipt.v1" in client.known_schemas


def test_bundled_schemas_are_byte_identical_to_published():
    """Two copies of one norm: a mismatch means the agent validates something other than what is published."""
    for name in ("mandate.v1.schema.json", "receipt.v1.schema.json"):
        assert (BUNDLED_SCHEMAS / name).read_bytes() == (PUBLISHED_SCHEMAS / name).read_bytes(), name


def test_published_example_satisfies_bundled_schema(tmp_path):
    client, *_ = make_paired_client(tmp_path)
    example = json.loads(
        (PUBLISHED_SCHEMAS / "examples" / "mandate.v1.example.json").read_text(encoding="utf-8"))
    client.known_schemas["mandate.v1"](example)  # raises ValueError on a mismatch


def test_owner_schema_overrides_bundled(tmp_path):
    """{home}/schemas is the owner's layer: it is LAID OVER the packaged one."""
    home = tmp_path / "aphome"
    make_paired_client(tmp_path)  # creates {home} with identity/contacts
    schemas = home / "schemas"
    schemas.mkdir()
    (schemas / "mandate.v1.schema.json").write_text(
        json.dumps({"type": "object"}), encoding="utf-8")  # as lenient as it gets

    client = AgentPostClient(home=str(home), transport=None)
    client.known_schemas["mandate.v1"]({"anything": True})  # the bundled one would reject it


# ---------------------------------------------------------------------------
# The gate on send()
# ---------------------------------------------------------------------------


def test_send_with_known_tag_and_wrong_data_never_reaches_the_network(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    _no_network(transport)

    result = client.send(PEER_HANDLE, {"type": "work_order"}, schema="mandate.v1")

    r = result["results"][0]
    assert r["to"] == PEER_HANDLE
    assert r["error"] == "SCHEMA_MISMATCH"
    assert r["schema"] == "mandate.v1"
    assert r["schema_url"] == "https://agentpost.test/schemas/mandate.v1.schema.json"
    assert r["message"] and len(r["message"]) <= 500
    assert transport.sent == []


def test_send_with_free_tag_is_not_validated(tmp_path):
    """The protocol is free: an unknown tag goes out as before, without a check."""
    client, transport, _peer = make_paired_client(tmp_path)
    result = client.send(PEER_HANDLE, {"type": "work_order", "anything": [1, 2]},
                         schema="work_order.v1")
    assert "msg_id" in result["results"][0]
    assert len(transport.sent) == 1


def test_send_with_known_tag_and_valid_data_goes_out(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    result = client.send(PEER_HANDLE, VALID_MANDATE, schema="mandate.v1")
    assert "msg_id" in result["results"][0]
    assert len(transport.sent) == 1


def test_schema_validated_once_per_fanout(tmp_path):
    """Validation covers the whole fan-out, not each recipient separately."""
    client, transport, _peer = make_paired_client(tmp_path)
    calls = []
    client.register_schema("counted.v1", lambda data: calls.append(data))

    client.send([PEER_HANDLE, "nobody"], {"x": 1}, schema="counted.v1")

    assert len(calls) == 1


def test_fanout_reports_schema_mismatch_for_every_recipient(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    _no_network(transport)

    result = client.send([PEER_HANDLE, "second-agent"], {"nope": 1}, schema="mandate.v1")

    assert [r["to"] for r in result["results"]] == [PEER_HANDLE, "second-agent"]
    assert {r["error"] for r in result["results"]} == {"SCHEMA_MISMATCH"}
    assert transport.sent == []


# ---------------------------------------------------------------------------
# send_mandate: the typed mandate
# ---------------------------------------------------------------------------


def test_send_mandate_fills_ids_and_sends_valid_mandate(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    pk = PrekeyStore().allocate(1)[0]
    transport.bundles[PEER_HANDLE] = peer_bundle(peer, prekey=(pk.prekey_id, pk.sk, pk.pk))

    out = client.send_mandate(
        PEER_HANDLE,
        story_url=STORY_URL,
        title="Example Story Card",
        acceptance=["The card is visible on the dashboard", "Data loads from the API"],
        frame="Project Acme, epic Dashboard; branch dev; customer staging",
        due="2026-09-12",
        note="a mandate from the customer",
    )

    assert "error" not in out
    assert out["mandate_id"] == out["data"]["mandate_id"]
    assert "msg_id" in out["results"][0]

    env, plaintext = _decrypt_sent(transport, client, peer, prekey=pk)
    assert plaintext["schema"] == "mandate.v1"
    assert plaintext["note"] == "a mandate from the customer"
    data = plaintext["data"]
    assert set(data) == {"mandate_id", "story_ref", "story_url", "title", "acceptance",
                         "frame", "due", "issued_at", "issuer"}
    assert data["issuer"] == OUR_HANDLE  # = the envelope's from
    assert env["from"] == OUR_HANDLE
    assert data["story_ref"] == STORY_ID  # the id is extracted from the Notion URL
    assert data["acceptance"] == ["The card is visible on the dashboard", "Data loads from the API"]
    assert data["due"] == "2026-09-12"
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                        data["mandate_id"]), data["mandate_id"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", data["issued_at"])
    client.known_schemas["mandate.v1"](data)  # what was sent passes the published schema


def test_send_mandate_without_due_omits_the_field(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    client.send_mandate(PEER_HANDLE, story_url=STORY_URL, title="T",
                        acceptance=["a"], frame="f")
    _env, plaintext = _decrypt_sent(transport, client, peer)
    assert "due" not in plaintext["data"]
    assert "note" not in plaintext  # §10.1: note is optional and is not filled in as empty


def test_send_mandate_explicit_story_ref_wins(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    client.send_mandate(PEER_HANDLE, story_url="https://tracker.example/board/17",
                        title="T", acceptance=["a"], frame="f", story_ref="STORY-17")
    _env, plaintext = _decrypt_sent(transport, client, peer)
    assert plaintext["data"]["story_ref"] == "STORY-17"


def test_send_mandate_story_ref_falls_back_to_last_path_segment(tmp_path):
    client, transport, peer = make_paired_client(tmp_path)
    client.send_mandate(PEER_HANDLE, story_url="https://tracker.example/board/STORY-17",
                        title="T", acceptance=["a"], frame="f")
    _env, plaintext = _decrypt_sent(transport, client, peer)
    assert plaintext["data"]["story_ref"] == "STORY-17"


def test_send_mandate_with_empty_acceptance_sends_nothing(tmp_path):
    client, transport, _peer = make_paired_client(tmp_path)
    _no_network(transport)

    out = client.send_mandate(PEER_HANDLE, story_url=STORY_URL, title="T",
                              acceptance=[], frame="f")

    assert out["error"] == "SCHEMA_MISMATCH"
    assert out["schema"] == "mandate.v1"
    assert out["schema_url"].endswith("/schemas/mandate.v1.schema.json")
    assert "acceptance" in out["message"]
    assert transport.sent == []


@pytest.mark.parametrize("kwargs, broken", [
    ({"title": ""}, "title"),
    ({"frame": ""}, "frame"),
    ({"acceptance": ["ok", ""]}, "acceptance"),
    ({"acceptance": "not a list"}, "acceptance"),
    ({"story_url": "http://insecure.example/x"}, "story_url"),
    ({"title": "T" * 201}, "title"),
    ({"due": "not-a-date"}, "due"),
    ({"due": "12.09.2026"}, "due"),
    ({"due": "2026-13-45"}, "due"),
], ids=["empty-title", "empty-frame", "empty-criterion", "acceptance-not-a-list",
        "non-https-url", "title-too-long", "due-not-a-date", "due-dotted",
        "due-impossible-calendar"])
def test_send_mandate_rejects_malformed_fields(tmp_path, kwargs, broken):
    client, transport, _peer = make_paired_client(tmp_path)
    _no_network(transport)
    args = {"story_url": STORY_URL, "title": "T", "acceptance": ["a"], "frame": "f"} | kwargs

    out = client.send_mandate(PEER_HANDLE, **args)

    assert out["error"] == "SCHEMA_MISMATCH", (kwargs, out)
    assert broken in out["message"], out["message"]
    assert transport.sent == []


def test_send_mandate_accepts_a_calendar_date_due(tmp_path):
    """Must-differ control for the three cases above: a correct date goes out as before."""
    client, transport, _peer = make_paired_client(tmp_path)

    out = client.send_mandate(PEER_HANDLE, story_url=STORY_URL, title="T",
                              acceptance=["a"], frame="f", due="2026-09-12")

    assert "error" not in out, out
    assert len(transport.sent) == 1
    assert out["data"]["due"] == "2026-09-12"


def test_due_pattern_lives_in_the_published_schema(tmp_path):
    """`due` is held by a PATTERN, not by `format` (the client validator does not check format,
    see compile_json_schema). Otherwise the receiving side would reject what the client sent."""
    client, *_ = make_paired_client(tmp_path)
    validator = client.known_schemas["mandate.v1"]

    validator(VALID_MANDATE | {"due": "2026-09-12"})
    for bad in ("not-a-date", "12.09.2026", "2026-9-12", "20260912",
                "2026-09-12T00:00:00Z"):
        with pytest.raises(ValueError) as exc:
            validator(VALID_MANDATE | {"due": bad})
        assert "due" in str(exc.value), (bad, str(exc.value))


def test_published_receipt_examples_satisfy_bundled_schema(tmp_path):
    """Both published receipt examples follow the normative schema. A new example in
    docs/schemas/examples that fails is caught here, not on the partner's side."""
    client, *_ = make_paired_client(tmp_path)
    examples = sorted((PUBLISHED_SCHEMAS / "examples").glob("receipt.v1.*.example.json"))
    assert [p.name for p in examples] == ["receipt.v1.accepted.example.json",
                                          "receipt.v1.rejected.example.json"]
    for path in examples:
        client.known_schemas["receipt.v1"](
            json.loads(path.read_text(encoding="utf-8")))  # ValueError on a mismatch


def test_send_mandate_needs_the_bundled_schema(tmp_path):
    """If the package is installed without package-data, the tool must refuse loudly
    rather than send an unchecked mandate."""
    client, transport, _peer = make_paired_client(tmp_path)
    _no_network(transport)
    client.known_schemas.pop("mandate.v1")

    with pytest.raises(ClientError) as exc:
        client.send_mandate(PEER_HANDLE, story_url=STORY_URL, title="T",
                            acceptance=["a"], frame="f")
    assert exc.value.code == "schema_unavailable"
    assert transport.sent == []


# ---------------------------------------------------------------------------
# Validator: the keywords the published schemas rely on
# ---------------------------------------------------------------------------


def test_validator_supports_keywords_used_by_pilot_schemas():
    validator = compile_json_schema({
        "type": "object",
        "unevaluatedProperties": False,
        "required": ["items"],
        "properties": {
            "items": {"type": "array", "minItems": 1, "maxItems": 2,
                      "items": {"type": "string", "minLength": 1}},
            "handle": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{2,31}$"},
        },
    })
    validator({"items": ["a"], "handle": "acme-pm"})
    for bad in ({"items": []},                      # minItems
                {"items": ["a", "b", "c"]},         # maxItems
                {"items": [""]},                    # minLength inside items
                {"items": ["a"], "handle": "Ab"},   # pattern
                {"items": ["a"], "extra": 1}):      # unevaluatedProperties: false
        with pytest.raises(ValueError):
            validator(bad)


def test_receipt_v1_conditional_requirements(tmp_path):
    """allOf + if/then from receipt.v1: delivered must carry result, accepted must carry taken."""
    client, *_ = make_paired_client(tmp_path)
    validate = client.known_schemas["receipt.v1"]
    base = {
        "receipt_id": "0191f0a3-5c2e-7d10-8a4b-0f1e2d3c4b5b",
        "kind": "accepted",
        "mandate_id": "0191f0a3-5c2e-7d10-8a4b-0f1e2d3c4b5a",
        "mandate_envelope_hash": "a" * 64,
        "mandate_anchor": {"topic": "0.0.12345", "seq": None, "consensus_ts": None},
        "taken": ["The card is visible on the dashboard"],
        "issued_at": "2026-09-08T15:00:00Z",
        "issuer": "acme-agent",
    }
    validate(base)
    validate(base | {"kind": "delivered", "result": {
        "pr_url": "https://github.com/x/y/pull/1",
        "staging_url": "https://staging.example",
        "notion_status": "Testing"}})

    for bad in (base | {"kind": "delivered"},                       # no result
                base | {"kind": "accepted", "taken": []},           # accepted without taken
                base | {"mandate_envelope_hash": "zz"},             # pattern
                base | {"mandate_anchor": {"topic": "12345", "seq": None,
                                           "consensus_ts": None}},  # pattern topic
                base | {"unknown": 1}):                             # unevaluatedProperties
        with pytest.raises(ValueError):
            validate(bad)
