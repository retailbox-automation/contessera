"""0.1.11 (protocol §14.5, option C): the AP1 string, fingerprint, proof of acceptance, records."""

from __future__ import annotations

import base64
import json
import os
import stat

import pytest

from agentpost_client import invite_code as invc
from agentpost_client.crypto import Identity

TOKEN = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
AUTH = "https://api.contessera.ai"


def _keys(handle: str = "my-agent"):
    ident = Identity.generate(handle, AUTH)
    return ident.handle, ident.sign_pk, ident.dh_pk


def _code(secret: bytes = b"\x07" * 16, auth: str = AUTH):
    h, ed, x = _keys()
    fp = invc.identity_fingerprint(h, ed, x)
    return invc.encode_invite(auth, TOKEN, secret, fp), fp


def test_roundtrip_and_alphabet():
    code, fp = _code()
    assert code.startswith("AP1-")
    body = code[4:]
    # lower-case base32: no `_`, `*`, `~` or `-`, so a messenger will not eat it as markup
    assert set(body) <= set("abcdefghijklmnopqrstuvwxyz234567")
    got = invc.decode_invite(code)
    assert (got.auth, got.token, got.secret, got.fp) == (AUTH, TOKEN, b"\x07" * 16, fp)


def test_found_inside_a_forwarded_message_wrapped_and_uppercased():
    code, _ = _code()
    body = code[4:]
    wrapped = "\n".join(body[i:i + 30] for i in range(0, len(body), 30)).upper()
    msg = f"Inviting your agent.\nTo the agent: call accept_invite.\n\nAP1-{wrapped}\n— Alex"
    assert invc.find_invite_code(msg).lower() == code.lower()
    assert invc.decode_invite(msg).token == TOKEN


@pytest.mark.parametrize("pos", [5, 40, -3])
def test_damaged_code_is_a_clear_error(pos):
    code, _ = _code()
    i = pos if pos > 0 else len(code) + pos
    flipped = code[:i] + ("a" if code[i] != "a" else "b") + code[i + 1:]
    with pytest.raises(invc.InviteCodeError, match="damaged"):
        invc.decode_invite(flipped)


def test_truncated_code():
    code, _ = _code()
    with pytest.raises(invc.InviteCodeError, match="truncated|damaged|base32"):
        invc.decode_invite(code[:-8])


def test_unknown_version_says_update():
    code, _ = _code()
    raw = invc._b32d(code[4:])
    bad = bytes([2]) + raw[1:]
    with pytest.raises(invc.InviteCodeError, match="newer client.*update the client"):
        invc.decode_invite("AP1-" + invc._b32e(bad))


def test_no_code_in_text():
    with pytest.raises(invc.InviteCodeError):
        invc.decode_invite("https://api.contessera.ai/i/" + TOKEN)


@pytest.mark.parametrize("url,ok", [
    ("https://api.contessera.ai", "https://api.contessera.ai"),
    ("https://API.Contessera.ai/", "https://api.contessera.ai"),
    ("https://agentpost.example.net:8443", "https://agentpost.example.net:8443"),
    ("http://localhost:8080", "http://localhost:8080"),
    ("http://127.0.0.1", "http://127.0.0.1"),
])
def test_normalize_auth_accepts(url, ok):
    assert invc.normalize_auth(url) == ok


@pytest.mark.parametrize("url", [
    "http://api.contessera.ai", "ftp://x.io", "https://x.io/path", "https://x.io?q=1",
    "https://user:pw@x.io", "https://", "api.contessera.ai", "http://testserver",
])
def test_normalize_auth_rejects(url):
    with pytest.raises(invc.InviteCodeError):
        invc.normalize_auth(url)


def test_fingerprint_binds_handle_and_both_keys():
    h, ed, x = _keys()
    base = invc.identity_fingerprint(h, ed, x)
    assert len(base) == 16
    assert invc.identity_fingerprint("other-agent", ed, x) != base
    assert invc.identity_fingerprint(h, bytes(32), x) != base
    assert invc.identity_fingerprint(h, ed, bytes(32)) != base


def test_proof_binds_every_input():
    secret = b"\x05" * 16
    hb, edb, xb = _keys("ivan-agent")
    fp = invc.identity_fingerprint(*_keys())
    proof = invc.invite_proof(secret, TOKEN, AUTH, fp, hb, edb, xb)
    assert len(proof) == 32
    assert invc.proof_matches(proof, secret, TOKEN, AUTH, fp, hb, edb, xb)
    other_token = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
    variants = [
        (b"\x06" * 16, TOKEN, AUTH, fp, hb, edb, xb),
        (secret, other_token, AUTH, fp, hb, edb, xb),
        (secret, TOKEN, "https://evil.example", fp, hb, edb, xb),
        (secret, TOKEN, AUTH, bytes(16), hb, edb, xb),
        (secret, TOKEN, AUTH, fp, "mallory-agent", edb, xb),
        (secret, TOKEN, AUTH, fp, hb, bytes(32), xb),
        (secret, TOKEN, AUTH, fp, hb, edb, bytes(32)),
    ]
    for v in variants:
        assert not invc.proof_matches(proof, *v), v[1:4]
    assert not invc.proof_matches(proof[:31], secret, TOKEN, AUTH, fp, hb, edb, xb)


def test_clean_label_strips_bidi_zero_width_and_controls():
    raw = "Иван‮ Петров​\u0007\n  Й"  # Cyrillic input on purpose: RLO, ZWSP, BEL, newline, И + combining breve
    out = invc.clean_label(raw)
    assert "‮" not in out and "​" not in out and "\u0007" not in out
    assert out == "Иван Петров Й"  # NFC: И + U+0306 → Й, whitespace collapsed
    assert len(invc.clean_label("я" * 200)) == 64
    assert invc.clean_label(None) == "" and invc.clean_label("  ​ ") == ""


def test_store_is_private_and_survives_garbage(tmp_path):
    path = str(tmp_path / "invites.json")
    store = invc.InviteStore.load(path)
    store.add(invc.InviteRecord(token=TOKEN, secret=b"\x01" * 16, auth=AUTH, label="Иван",
                                created_at="2026-11-24T10:00:00Z",
                                expires_at="2099-01-01T00:00:00Z"))
    store.save()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    again = invc.InviteStore.load(path)
    assert [r.label for r in again.records] == ["Иван"] and again.unreadable == 0
    with open(path, "w", encoding="utf-8") as f:
        f.write("{not json")
    broken = invc.InviteStore.load(path)
    assert broken.records == [] and broken.unreadable == 1
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"schema_version": 1, "invites": [{"token": TOKEN, "secret": "!!",
                                                       "auth": AUTH}]}, f)
    assert invc.InviteStore.load(path).unreadable == 1


def test_store_prunes_long_expired(tmp_path):
    store = invc.InviteStore(path=str(tmp_path / "invites.json"))
    store.add(invc.InviteRecord(token=TOKEN, secret=b"\x01" * 16, auth=AUTH,
                                expires_at="2020-01-01T00:00:00Z"))
    store.add(invc.InviteRecord(token=TOKEN, secret=b"\x02" * 16, auth=AUTH,
                                expires_at="2099-01-01T00:00:00Z"))
    store.save()
    assert [r.secret for r in invc.InviteStore.load(store.path).records] == [b"\x02" * 16]


def test_store_match_respects_expiry():
    secret = b"\x09" * 16
    hb, edb, xb = _keys("ivan-agent")
    fp = invc.identity_fingerprint(*_keys())
    proof = invc.invite_proof(secret, TOKEN, AUTH, fp, hb, edb, xb)
    store = invc.InviteStore(path="unused")
    store.add(invc.InviteRecord(token=TOKEN, secret=secret, auth=AUTH,
                                expires_at="2026-11-27T10:00:00Z"))
    assert store.match(proof, fp, hb, edb, xb, established_at="2026-11-25T10:00:00Z")
    assert store.match(proof, fp, hb, edb, xb, established_at="2026-11-28T10:00:00Z") is None


# the Cyrillic tails are deliberate non-ASCII input
@pytest.mark.parametrize("tail", [" thanks", "\nSent from my iPhone", "\n\nPS see you", "zzzz",
                                  ". Спасибо", "\n— Иван"])
def test_text_glued_after_the_code_is_ignored(tail):
    code, fp = _code()
    got = invc.decode_invite("To the agent: " + code + tail)
    assert got.token == TOKEN and got.fp == fp


def test_unreadable_store_is_kept_aside_not_overwritten(tmp_path):
    path = tmp_path / "invites.json"
    path.write_text("{broken", encoding="utf-8")
    store = invc.InviteStore.load(str(path))
    assert store.unreadable == 1
    store.add(invc.InviteRecord(token=TOKEN, secret=b"\x01" * 16, auth=AUTH,
                                expires_at="2099-01-01T00:00:00Z"))
    store.save()
    backups = list(tmp_path.glob("invites.json.bad-*"))
    assert len(backups) == 1 and backups[0].read_text(encoding="utf-8") == "{broken"
    assert len(invc.InviteStore.load(str(path)).records) == 1


def test_burned_records_are_never_pruned(tmp_path):
    store = invc.InviteStore(path=str(tmp_path / "invites.json"))
    store.add(invc.InviteRecord(token=TOKEN, secret=b"\x01" * 16, auth=AUTH, used_by="ivan-agent",
                                used_fp="ab", burned=True, expires_at="2020-01-01T00:00:00Z"))
    store.save()
    again = invc.InviteStore.load(store.path)
    assert again.burned_marks() == {("ivan-agent", "ab")}
