"""0.1.11 (protocol §14.5, option C): confirmation through an AP1 invite, both sides and the page.

The server here is fake (FakeTransport), on purpose: the negative scenarios (the server swapping
keys, a forged proof, a second claimant for one invite) cannot be reproduced with an honest
server. The end-to-end path through a real server is covered by the server's own tests.
The browser is a fake opener; the network is only loopback to the client's own test page.
"""

from __future__ import annotations

import base64
import html as html_mod
import http.client
import json
import re
import uuid
from urllib.parse import unquote, urlencode, urlparse

import pytest

from agentpost_client import invite_code as invc
from agentpost_client.crypto import Identity, PrekeyStore
from agentpost_client.crypto.keys import b64e
from agentpost_client.inbox import (
    INVITE_USED_MESSAGE,
    AgentPostClient,
    ClientError,
    TransportError,
)
from agentpost_client.mcp_server import build_server

from apclient_testkit import FakeTransport, peer_bundle

SERVER = "https://agentpost.test"
A_HANDLE, B_HANDLE, M_HANDLE = "my-agent", "ivan-agent", "mallory-agent"
TOKEN = base64.urlsafe_b64encode(b"\x01" * 32).decode().rstrip("=")  # FakeTransport.create_invite


def _home(tmp_path, name: str, handle: str) -> tuple[str, Identity]:
    home = tmp_path / name
    home.mkdir()
    ident = Identity.generate(handle, SERVER, created_at="2026-11-24T00:00:00Z")
    ident.save(str(home / "identity.json"))
    store = PrekeyStore()
    store.allocate(3)
    store.save(str(home / "prekeys.json"))
    return str(home), ident


@pytest.fixture
def pair(tmp_path):
    """A invites "Иван Петров" (a deliberately non-ASCII name), B accepts the string. Returns everything the tests need."""
    a_home, a_id = _home(tmp_path, "a", A_HANDLE)
    b_home, b_id = _home(tmp_path, "b", B_HANDLE)
    ta, tb = FakeTransport(our_handle=A_HANDLE), FakeTransport(our_handle=B_HANDLE)
    # an expiry like a real server's, in the future (FakeTransport returns a past one by default)
    ta.create_invite = lambda: {"invite_url": f"{SERVER}/i/{TOKEN}", "token": TOKEN,
                                "expires_at": "2099-01-01T00:00:00Z"}
    a = AgentPostClient(home=a_home, transport=ta)
    b = AgentPostClient(home=b_home, transport=tb)
    inv = a.create_invite(name="Иван Петров")
    tb.invites[TOKEN] = {"paired_with": A_HANDLE,
                         "bundle": {**peer_bundle(a_id), "established_at": "2026-11-24T10:00:00Z"}}
    return {"a": a, "b": b, "ta": ta, "tb": tb, "a_id": a_id, "b_id": b_id, "inv": inv,
            "tmp": tmp_path}


def _paired_notice(handle: str, ident: Identity, proof: str | None,
                   established_at: str = "2026-11-24T10:00:00Z") -> dict:
    data = {"handle": handle, "ed25519_pk": b64e(ident.sign_pk), "x25519_pk": b64e(ident.dh_pk),
            "established_at": established_at}
    if proof is not None:
        data["invite_proof"] = proof
    return {"v": 1, "msg_id": str(uuid.uuid4()), "thread_id": None, "from": "system",
            "to": A_HANDLE, "sent_at": established_at,
            "sys": {"type": "contact.paired", "data": data}}


def _deliver(a: AgentPostClient, ta: FakeTransport, notice: dict) -> tuple[dict, dict]:
    ta.mailbox.append(notice)
    res = a.check_inbox()
    return next(m for m in res["system"] if m.get("msg_id") == notice["msg_id"]), res


def _accept_and_deliver(p) -> tuple[dict, dict]:
    out = p["b"].accept_invite(p["inv"]["share_text"])
    proof = p["tb"].accept_proofs[-1]
    entry, res = _deliver(p["a"], p["ta"], _paired_notice(B_HANDLE, p["b_id"], proof))
    return out, entry


# --- fake browser and requests to the page --------------------------------------------------


class Recorder:
    def __init__(self):
        self.urls: list[str] = []

    def __call__(self, launcher_uri: str) -> bool:
        body = open(unquote(urlparse(launcher_uri).path), encoding="utf-8").read()
        m = re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', body)
        self.urls.append(html_mod.unescape(m.group(1)))
        return True


def _get(url: str, query: str = "") -> tuple[int, str]:
    u = urlparse(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    conn.request("GET", u.path + query, headers={"Host": u.netloc})
    r = conn.getresponse()
    return r.status, r.read().decode("utf-8")


def _post(url: str, form: dict) -> tuple[int, str]:
    u = urlparse(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    payload = urlencode(form).encode()
    conn.request("POST", u.path, body=payload, headers={
        "Host": u.netloc, "Origin": f"http://{u.netloc}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Length": str(len(payload))})
    r = conn.getresponse()
    return r.status, r.read().decode("utf-8")


def _hidden_code(body: str) -> str:
    return html_mod.unescape(re.search(r'name="code" value="([^"]+)"', body).group(1))


def _visible(body: str) -> str:
    return re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", "", body, flags=re.S))


# --- creating an invite ---------------------------------------------------------------------


def test_create_invite_stores_secret_privately_and_returns_only_the_code(pair):
    inv, a = pair["inv"], pair["a"]
    assert inv["kind"] == "code" and inv["name"] == "Иван Петров"
    code = invc.decode_invite(inv["invite_code"])
    assert code.token == TOKEN and code.auth == SERVER
    assert code.fp == invc.identity_fingerprint(A_HANDLE, pair["a_id"].sign_pk, pair["a_id"].dh_pk)
    assert inv["invite_code"] in inv["share_text"] and "install.md" in inv["share_text"]
    assert "invite_url" not in inv and "/i/" not in inv["share_text"]
    store = invc.InviteStore.load(a.invites_path)
    assert [(r.token, r.secret, r.label) for r in store.records] == [(TOKEN, code.secret,
                                                                       "Иван Петров")]
    # the secret does not go to the server: create_invite has an empty body, the client builds the string
    assert b64e(code.secret) not in json.dumps(inv)


def test_create_invite_refuses_a_server_it_cannot_name(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    Identity.generate(A_HANDLE, "http://testserver").save(str(home / "identity.json"))
    t = FakeTransport(our_handle=A_HANDLE)
    c = AgentPostClient(home=str(home), transport=t)
    with pytest.raises(ClientError) as ei:
        c.create_invite(name="X")
    assert ei.value.code == "invite_code_unavailable" and "classic" in ei.value.message
    assert c.create_invite(classic=True)["kind"] == "link"


# --- the accepting side ----------------------------------------------------------------------


def test_accept_code_verifies_inviter_keys_and_sends_a_proof(pair):
    out = pair["b"].accept_invite(pair["inv"]["share_text"])  # the whole forwarded message
    assert out["paired_with"] == A_HANDLE and out["verified"] is True
    assert out["verified_method"] == "invite" and "safety_number" not in out
    c = pair["b"].contacts.get(A_HANDLE)
    assert c.verified and c.verified_method == "invite"
    proof = pair["tb"].accept_proofs[-1]
    code = invc.decode_invite(pair["inv"]["invite_code"])
    assert invc.proof_matches(base64.b64decode(proof), code.secret, TOKEN, SERVER, code.fp,
                              B_HANDLE, pair["b_id"].sign_pk, pair["b_id"].dh_pk)


@pytest.mark.parametrize("tamper", ["ed", "x", "handle"])
def test_accept_refuses_inviter_keys_the_code_does_not_name(pair, tamper):
    """The server swapped the inviter's keys (or handle): nothing gets pinned."""
    fake = Identity.generate(A_HANDLE, SERVER)
    bundle = dict(pair["tb"].invites[TOKEN]["bundle"])
    paired_with = A_HANDLE
    if tamper == "ed":
        bundle["ed25519_pk"] = b64e(fake.sign_pk)
    elif tamper == "x":
        bundle["x25519_pk"] = b64e(fake.dh_pk)
    else:
        paired_with = "other-agent"
    pair["tb"].invites[TOKEN] = {"paired_with": paired_with, "bundle": bundle}
    with pytest.raises(ClientError) as ei:
        pair["b"].accept_invite(pair["inv"]["invite_code"])
    assert ei.value.code == "invite_key_mismatch"
    assert pair["b"].contacts.get(paired_with) is None
    assert not pair["b"].contacts.contacts


def test_used_invite_tells_ivan_to_warn_the_inviter(pair):
    def used(token, invite_proof=None):
        raise TransportError("invite_expired_or_used", 410, "used")
    pair["tb"].accept_invite = used
    with pytest.raises(ClientError) as ei:
        pair["b"].accept_invite(pair["inv"]["invite_code"])
    assert ei.value.code == "invite_expired_or_used" and ei.value.message == INVITE_USED_MESSAGE
    assert "intercepted" in INVITE_USED_MESSAGE


def test_damaged_code_is_not_sent_anywhere(pair):
    code = pair["inv"]["invite_code"]
    bad = code[:20] + ("a" if code[20] != "a" else "b") + code[21:]
    with pytest.raises(ClientError) as ei:
        pair["b"].accept_invite(bad)
    assert ei.value.code == "invalid_invite_code"
    assert pair["tb"].accept_proofs == []


def test_fresh_agent_registers_on_the_server_named_in_the_code(pair, tmp_path, monkeypatch):
    fresh = AgentPostClient(home=str(tmp_path / "fresh"),
                            transport_factory=lambda ident: pair["tb"])
    out = fresh.accept_invite(pair["inv"]["share_text"], handle="fresh-agent")
    assert fresh.identity.server_url == SERVER and out["verified"] is True
    assert "server_trust_notice" in out
    monkeypatch.setenv("AGENTPOST_TRUSTED_SERVERS", "api.contessera.ai")
    other = AgentPostClient(home=str(tmp_path / "other"),
                            transport_factory=lambda ident: pair["tb"])
    with pytest.raises(ClientError) as ei:
        other.accept_invite(pair["inv"]["invite_code"], handle="other-agent")
    assert ei.value.code == "untrusted_server_url"


# --- the inviting side -----------------------------------------------------------------------


def test_matching_proof_marks_contact_as_came_by_your_invite(pair):
    out, entry = _accept_and_deliver(pair)
    assert entry["invite"] == {"proven": True, "name": "Иван Петров"}
    assert "safety_number" not in entry and "Is this Иван Петров?" in entry["instruction"]
    c = pair["a"].contacts.get(B_HANDLE)
    assert c.invite_label == "Иван Петров" and c.invite_proven_at and not c.verified
    rec = invc.InviteStore.load(pair["a"].invites_path).records[0]
    assert rec.used_by == B_HANDLE and not rec.burned
    # until the owner presses the button, sending is closed (§13: a human confirms); the hint is about the page
    res = pair["a"].send(B_HANDLE, {"text": "hi"})
    r0 = res["results"][0]
    assert r0["error"] == "E_UNVERIFIED_RECIPIENT"
    assert "Is this Иван Петров?" in r0["message"] and "safety number" not in r0["message"]


def test_redelivered_notice_keeps_the_mark(pair):
    _, first = _accept_and_deliver(pair)
    proof = pair["tb"].accept_proofs[-1]
    again, _ = _deliver(pair["a"], pair["ta"], _paired_notice(B_HANDLE, pair["b_id"], proof))
    assert again["invite"]["proven"] is True
    assert invc.InviteStore.load(pair["a"].invites_path).records[0].burned is False


@pytest.mark.parametrize("case", ["forged", "keys_swapped", "handle_swapped", "no_proof",
                                  "garbage"])
def test_no_mark_without_a_matching_proof(pair, case):
    """Without a matching proof, only comparing the digits, as before."""
    pair["b"].accept_invite(pair["inv"]["invite_code"])
    proof = pair["tb"].accept_proofs[-1]
    ident, handle = pair["b_id"], B_HANDLE
    if case == "forged":
        proof = b64e(bytes(32))
    elif case == "keys_swapped":  # the server slipped in its own keys under the invitee's proof
        ident = Identity.generate(B_HANDLE, SERVER)
    elif case == "handle_swapped":
        handle = "other-agent"
    elif case == "no_proof":
        proof = None
    else:
        proof = "!!not base64!!"
    entry, res = _deliver(pair["a"], pair["ta"], _paired_notice(handle, ident, proof))
    assert entry.get("invite", {}).get("proven") is not True
    assert len(entry["safety_number"]) == 35
    c = pair["a"].contacts.get(handle)
    assert not c.invite_proven_at
    if case != "no_proof":
        assert any("matched none" in w for w in res["warnings"])


def test_proof_after_the_invite_expired_gets_no_mark(pair):
    store = invc.InviteStore.load(pair["a"].invites_path)
    store.records[0].expires_at = "2026-11-25T10:00:00Z"
    store.save()
    pair["b"].accept_invite(pair["inv"]["invite_code"])
    proof = pair["tb"].accept_proofs[-1]
    entry, _ = _deliver(pair["a"], pair["ta"], _paired_notice(
        B_HANDLE, pair["b_id"], proof, established_at="2026-11-26T10:00:00Z"))
    assert entry.get("invite", {}).get("proven") is not True


def test_second_claimant_burns_the_invite_for_both(pair):
    """The server accepted one invite twice (violating §14.1): nobody gets the mark, and an
    invite confirmation already given is withdrawn."""
    _accept_and_deliver(pair)
    first = pair["a"].contacts.get(B_HANDLE)
    first.verified, first.verified_method = True, "invite"
    pair["a"]._save_contacts()
    m_id = Identity.generate(M_HANDLE, SERVER)
    code = invc.decode_invite(pair["inv"]["invite_code"])
    m_proof = b64e(invc.invite_proof(code.secret, TOKEN, SERVER, code.fp, M_HANDLE,
                                     m_id.sign_pk, m_id.dh_pk))
    entry, res = _deliver(pair["a"], pair["ta"], _paired_notice(M_HANDLE, m_id, m_proof))
    assert entry.get("invite", {}).get("proven") is not True
    assert any("TWO agents" in w for w in res["warnings"])
    b = pair["a"].contacts.get(B_HANDLE)
    assert not b.invite_proven_at and not b.verified
    assert invc.InviteStore.load(pair["a"].invites_path).records[0].burned


# --- the "Это Иван?" page (Russian is the default page language) ----------------------------


@pytest.fixture
def page(pair):
    _accept_and_deliver(pair)
    rec = Recorder()
    res = pair["a"].open_confirm_page(B_HANDLE, opener=rec)
    assert res == {"confirm_page": "opened", "mode": "invite", "expires_in_s": 600}
    return pair, rec.urls[-1]


def test_page_shows_name_handle_badge_and_no_digits(page):
    pair, url = page
    status, body = _get(url)
    assert status == 200
    text = _visible(body)
    for s in ("Это", "Иван?", "Иван Петров", B_HANDLE, "Пришёл по вашей ссылке-приглашению",
              "Да, это Иван", "Нет, я его не знаю",
              "Агенты начнут переписываться после вашего ответа", A_HANDLE):
        assert s in text, s
    assert not re.search(r"\d{5} \d{5}", text)  # not a single group of digits on the screen
    assert "<script" not in body.lower()
    status_en, body_en = _get(url, "?lang=en")
    assert status_en == 200 and "Is this" in body_en and "Yes, it&#x27;s Иван" in body_en


def test_yes_confirms_with_method_invite(page):
    pair, url = page
    _, body = _get(url)
    status, result = _post(url, {"answer": "match", "code": _hidden_code(body), "lang": "ru"})
    assert status == 200 and "Иван Петров в контактах" in result
    c = pair["a"].contacts.get(B_HANDLE)
    assert c.verified and c.verified_method == "invite"
    disk = json.load(open(pair["a"].contacts_path, encoding="utf-8"))
    rec = next(x for x in disk["contacts"] if x["handle"] == B_HANDLE)
    assert rec["verified"] and rec["verified_method"] == "invite"
    assert rec["invite_label"] == "Иван Петров"
    pair["ta"].bundles[B_HANDLE] = peer_bundle(pair["b_id"])
    sent = pair["a"].send(B_HANDLE, {"text": "hello"})
    assert sent["results"][0].get("msg_id")


def test_no_declines_and_the_page_does_not_come_back(page):
    pair, url = page
    _, body = _get(url)
    status, result = _post(url, {"answer": "mismatch", "code": _hidden_code(body)})
    assert status == 200 and "Не подключено" in result and "пригласите заново" in result
    c = pair["a"].contacts.get(B_HANDLE)
    assert not c.verified and c.declined_at
    assert pair["a"].page_answer(B_HANDLE) == "declined"
    assert pair["a"].open_confirm_page(B_HANDLE, opener=Recorder()) == {
        "confirm_page": "declined", "mode": "invite"}


def test_yes_after_the_mark_was_withdrawn_confirms_nothing(page):
    pair, url = page
    _, body = _get(url)
    c = pair["a"].contacts.get(B_HANDLE)
    c.invite_proven_at = ""
    pair["a"]._save_contacts()
    status, result = _post(url, {"answer": "match", "code": _hidden_code(body)})
    assert "Ничего не подтверждено" in result
    assert not pair["a"].contacts.get(B_HANDLE).verified


def test_mcp_verify_contact_shows_no_digits_for_an_invited_contact(pair):
    import asyncio

    _accept_and_deliver(pair)
    pair["a"].page_opener = Recorder()
    srv = build_server(client=pair["a"])
    result = asyncio.run(srv.call_tool("verify_contact", {"handle": B_HANDLE}))
    assert result.is_error is False
    payload = json.loads(result.content[0].text)
    assert payload["confirm_page"] == "opened" and payload["mode"] == "invite"
    assert "safety_number" not in payload and payload["invite_name"] == "Иван Петров"
    assert "Is this Иван Петров?" in payload["instruction"] and "Yes, this is Иван" in payload["instruction"]


def test_label_and_handle_are_escaped_on_the_page():
    from agentpost_client.confirm_page import render_invite_form, render_invite_result

    evil = '<img src=x onerror=alert(1)>"Иван'
    body = render_invite_form("ivan-agent", evil, "my-agent", "1 2", 9).decode()
    assert "<img" not in body and "&lt;img" in body
    for kind in ("confirmed", "declined", "changed", "failed", "gone"):
        assert "<img" not in render_invite_result(kind, "ivan-agent", evil).decode()



def test_missing_proof_while_an_invite_is_open_is_not_silent(pair):
    """The server stripped invite_proof (or the other side's client is old): a warning, not silence."""
    pair["b"].accept_invite(pair["inv"]["invite_code"])
    entry, res = _deliver(pair["a"], pair["ta"], _paired_notice(B_HANDLE, pair["b_id"], None))
    assert entry["invite"] == {"proven": False, "expected": True}
    assert any("without an invite proof" in w for w in res["warnings"])
    assert len(entry["safety_number"]) == 35


def test_burn_in_another_process_is_not_undone_by_a_stale_copy(pair):
    """Process P1 keeps "came through the invite" and the confirmation in memory, process P2
    (cron `ap inbox`) burns the invite. Saving P1 does not bring the mark back; the page and
    sending in P1 do not see it."""
    _accept_and_deliver(pair)
    p1 = pair["a"]
    c1 = p1.contacts.get(B_HANDLE)
    c1.verified, c1.verified_method = True, "invite"
    p1._save_contacts()
    p2 = AgentPostClient(home=p1.home, transport=pair["ta"])
    m_id = Identity.generate(M_HANDLE, SERVER)
    code = invc.decode_invite(pair["inv"]["invite_code"])
    m_proof = b64e(invc.invite_proof(code.secret, TOKEN, SERVER, code.fp, M_HANDLE,
                                     m_id.sign_pk, m_id.dh_pk))
    _deliver(p2, pair["ta"], _paired_notice(M_HANDLE, m_id, m_proof))
    p1._save_contacts()  # P1's stale copy rewrites the whole file
    disk = json.load(open(p1.contacts_path, encoding="utf-8"))
    rec = next(x for x in disk["contacts"] if x["handle"] == B_HANDLE)
    assert not rec["invite_proven_at"] and not rec["verified"]
    assert p1.open_confirm_page(B_HANDLE, opener=Recorder())["mode"] == "code"
    pair["ta"].bundles[B_HANDLE] = peer_bundle(pair["b_id"])
    assert p1.send(B_HANDLE, {"t": 1})["results"][0]["error"] == "E_UNVERIFIED_RECIPIENT"


def test_open_invite_page_is_replaced_when_the_mark_is_withdrawn(page):
    """The "Это Иван?" page is open and the mark is withdrawn: the next call opens the digits
    page instead of saying "already open" about the page without digits."""
    pair, url = page
    c = pair["a"].contacts.get(B_HANDLE)
    c.invite_proven_at = ""
    rec = Recorder()
    res = pair["a"].open_confirm_page(B_HANDLE, opener=rec)
    assert res["confirm_page"] == "opened" and res["mode"] == "code"
    assert rec.urls and rec.urls[-1] != url
    status, body = _get(rec.urls[-1])
    assert status == 200 and re.search(r"\d{5} \d{5}", _visible(body))


def _burn_by_mallory(pair, client) -> None:
    m_id = Identity.generate(M_HANDLE, SERVER)
    code = invc.decode_invite(pair["inv"]["invite_code"])
    m_proof = b64e(invc.invite_proof(code.secret, TOKEN, SERVER, code.fp, M_HANDLE,
                                     m_id.sign_pk, m_id.dh_pk))
    _deliver(client, pair["ta"], _paired_notice(M_HANDLE, m_id, m_proof))


def test_after_burn_the_first_claimant_redelivered_gets_no_mark(pair):
    """A burned record does not give the mark to the first claimant on redelivery either."""
    _accept_and_deliver(pair)
    _burn_by_mallory(pair, pair["a"])
    proof = pair["tb"].accept_proofs[-1]
    again, _ = _deliver(pair["a"], pair["ta"], _paired_notice(B_HANDLE, pair["b_id"], proof))
    assert again.get("invite", {}).get("proven") is not True
    assert not pair["a"].contacts.get(B_HANDLE).invite_proven_at


def test_stale_process_redelivery_after_burn_gets_no_mark(pair):
    """P1 keeps the mark in memory, P2 burned the invite; redelivery to P1 comes without the mark."""
    _accept_and_deliver(pair)
    p1 = pair["a"]
    p2 = AgentPostClient(home=p1.home, transport=pair["ta"])
    _burn_by_mallory(pair, p2)
    assert p1.contacts.get(B_HANDLE).invite_proven_at  # P1's memory is still stale
    proof = pair["tb"].accept_proofs[-1]
    again, _ = _deliver(p1, pair["ta"], _paired_notice(B_HANDLE, pair["b_id"], proof))
    assert again.get("invite", {}).get("proven") is not True


def test_yes_refuses_a_burned_mark_even_if_the_file_kept_it(page):
    """The page was opened before the burn; someone restored the contacts file with the mark (a
    failure, another writer), and "Yes" still confirms nothing: the burned invite record is the truth."""
    from agentpost_client.inbox import ContactsStore

    pair, url = page
    _, body = _get(url)
    p2 = AgentPostClient(home=pair["a"].home, transport=pair["ta"])
    _burn_by_mallory(pair, p2)
    disk = ContactsStore.load(pair["a"].contacts_path)
    disk.get(B_HANDLE).invite_proven_at = "2026-11-24T10:00:00Z"
    disk.save(pair["a"].contacts_path)
    status, result = _post(url, {"answer": "match", "code": _hidden_code(body)})
    assert "Ничего не подтверждено" in result
    assert not ContactsStore.load(pair["a"].contacts_path).get(B_HANDLE).verified
