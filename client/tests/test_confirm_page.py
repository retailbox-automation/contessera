"""0.1.9: confirming a contact with a button on the owner's one-time page (confirm_page.py).

Properties held here:
- a human confirms on the page; the model cannot confirm, it does not have the page address;
- the page is only on 127.0.0.1, the token is single-use, a foreign Host and a request from a
  foreign page are rejected, the listener closes after an answer or on expiry;
- "Does not match" leaves the contact unconfirmed; a changed pin confirms nothing;
- no browser: the previous path through the terminal.
The network is only loopback to the client's own test page; the browser is a fake opener.
"""

import fcntl
import html as html_mod
import http.client
import io
import json
import os
import re
import socket
import stat
import threading
import time
from urllib.parse import unquote, urlencode, urlparse

import pytest

import agentpost_client.confirm_page as confirm_page
from agentpost_client.cli import main
from agentpost_client.confirm_page import ConfirmPage, open_in_browser
from agentpost_client.crypto import Identity, safety_number
from agentpost_client.inbox import ContactsStore
from agentpost_client.mcp_server import build_server

from apclient_testkit import PEER_HANDLE, SERVER_URL, make_paired_client


# --- helpers ---------------------------------------------------------------------------


def _page_url(launcher_uri: str) -> str:
    """The page address from the redirect file (as a browser reads it: meta refresh)."""
    path = unquote(urlparse(launcher_uri).path)
    body = open(path, encoding="utf-8").read()
    m = re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', body)
    assert m, body
    return html_mod.unescape(m.group(1))


class Recorder:
    """Fake browser: gets the address of the redirect file, reads the page address from it
    (as a browser does with meta refresh) and "opens" it (True) or "cannot" (False)."""

    def __init__(self, ok: bool = True):
        self.ok = ok
        self.urls: list[str] = []
        self.launchers: list[str] = []

    def __call__(self, launcher_uri: str) -> bool:
        self.launchers.append(launcher_uri)
        self.urls.append(_page_url(launcher_uri))
        return self.ok


def _req(url: str, method: str = "GET", *, host: str | None = None, origin: str | None = "same",
         fetch_site: str | None = None, form: dict | None = None, body: bytes | None = None,
         ctype: str = "application/x-www-form-urlencoded"):
    u = urlparse(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    headers = {"Host": host if host is not None else u.netloc}
    if method == "POST":
        if origin == "same":
            headers["Origin"] = f"http://{u.netloc}"
        elif origin is not None:
            headers["Origin"] = origin
        if fetch_site is not None:
            headers["Sec-Fetch-Site"] = fetch_site
        payload = body if body is not None else urlencode(form or {}).encode()
        headers["Content-Type"] = ctype
        headers["Content-Length"] = str(len(payload))
        conn.putrequest(method, u.path, skip_host=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders(payload)
    else:
        conn.putrequest(method, u.path, skip_host=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, data, hdrs


def _listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _wait_closed(port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _listening(port):
            return True
        time.sleep(0.05)
    return False


def _code(client) -> str:
    c = client.contacts.get(PEER_HANDLE)
    return safety_number(client.identity.sign_pk, client.identity.dh_pk, c.ed25519_pk, c.x25519_pk)


def _disk_contact(client):
    return ContactsStore.load(client.contacts_path).get(PEER_HANDLE)


@pytest.fixture
def opened(tmp_path):
    """An unverified contact + an open page (the address captured by the fake browser)."""
    client, _t, _peer = make_paired_client(tmp_path, verified=False)
    browser = Recorder(ok=True)
    res = client.open_confirm_page(PEER_HANDLE, opener=browser)
    assert res["confirm_page"] == "opened"
    url = browser.urls[-1]
    yield client, url, res
    page = client._confirm_pages.get(PEER_HANDLE)
    if page is not None:
        page.close()


# --- test-run guard: a real browser is never opened in tests ---------------------------


def test_autouse_guard_replaces_the_real_browser(_no_real_browser):
    """must-light: the replacement is in effect (otherwise verify_contact would open tabs in tests)."""
    assert confirm_page.open_in_browser is not open_in_browser or os.environ.get(
        "AGENTPOST_NO_BROWSER")
    assert os.environ.get("AGENTPOST_NO_BROWSER") == "1"
    assert confirm_page.open_in_browser("http://127.0.0.1:1/c/x") is False
    assert _no_real_browser == ["http://127.0.0.1:1/c/x"]


# --- opening, and what the model sees -------------------------------------------------------


def test_opener_gets_a_private_launcher_file_not_the_token(opened, tmp_path):
    """The opener's arguments are visible to other users of the machine: the token is not in
    them, it is in a 0600 file in the owner's home; the file is deleted as soon as the page is shown."""
    client, url, _ = opened
    page = client._confirm_pages[PEER_HANDLE]
    # the opened fixture already read the redirect file; find it again via the page
    launcher = page._launcher
    assert launcher and os.path.dirname(launcher) == client.home
    assert stat.S_IMODE(os.stat(launcher).st_mode) == 0o600
    token = urlparse(url).path[len("/c/"):]
    assert token not in launcher
    assert _req(url)[0] == 200
    assert not os.path.exists(launcher) and page._launcher is None


def test_launcher_is_gone_before_the_page_reaches_the_browser(opened, monkeypatch):
    """The launcher is gone before the response is returned, even if removal is slow."""
    client, url, _ = opened
    page = client._confirm_pages[PEER_HANDLE]
    launcher = page._launcher
    assert launcher and os.path.exists(launcher)
    real_drop = type(page)._drop_launcher

    def slow_drop(self):
        time.sleep(0.3)
        real_drop(self)

    monkeypatch.setattr(type(page), "_drop_launcher", slow_drop)
    assert _req(url)[0] == 200
    assert not os.path.exists(launcher), "the launcher survived the page response"


def test_launcher_removed_when_page_closes_unopened(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    browser = Recorder(ok=True)
    client.open_confirm_page(PEER_HANDLE, opener=browser)
    page = client._confirm_pages[PEER_HANDLE]
    launcher = page._launcher
    assert os.path.exists(launcher)
    page.close()
    assert not os.path.exists(launcher)


def test_result_for_the_model_carries_no_address(opened):
    client, url, res = opened
    u = urlparse(url)
    assert u.hostname == "127.0.0.1" and u.scheme == "http" and u.path.startswith("/c/")
    token = u.path[len("/c/"):]
    assert len(token) >= 43  # 256 bits in base64url
    dumped = json.dumps(res, ensure_ascii=False)
    assert token not in dumped and "127.0.0.1" not in dumped and "/c/" not in dumped
    assert set(res) == {"confirm_page", "expires_in_s", "mode"} and res["mode"] == "code"
    # opening the page ≠ confirming
    assert client.contacts.get(PEER_HANDLE).verified is False
    assert _disk_contact(client).verified is False


def test_page_listens_only_on_loopback(opened):
    client, url, _ = opened
    page = client._confirm_pages[PEER_HANDLE]
    assert page._httpd.server_address[0] == "127.0.0.1"


def test_get_shows_handle_and_all_30_digits_with_safe_headers(opened):
    client, url, _ = opened
    status, body, hdrs = _req(url)
    assert status == 200
    assert PEER_HANDLE in body
    assert _code(client) in body  # 6 groups of 5, exactly as in the CLI
    assert "Code matches" in body and "Does not match" in body
    assert "<script" not in body.lower()
    assert "default-src 'none'" in hdrs["content-security-policy"]
    assert hdrs["cache-control"] == "no-store"
    assert hdrs["x-frame-options"] == "DENY"
    assert hdrs["referrer-policy"] == "same-origin"


def test_wrong_token_is_404_and_changes_nothing(opened):
    client, url, _ = opened
    bad = url[:-4] + ("AAAA" if not url.endswith("AAAA") else "BBBB")
    assert _req(bad)[0] == 404
    status, *_ = _req(bad, "POST", form={"answer": "match", "code": _code(client)})
    assert status == 404
    assert _disk_contact(client).verified is False


@pytest.mark.parametrize("host", ["localhost:{port}", "evil.example", "127.0.0.1",
                                  "127.0.0.1:1", "attacker.test:{port}"])
def test_foreign_host_is_rejected(opened, host):
    """DNS rebinding: a foreign name pointing at 127.0.0.1 arrives with a foreign Host."""
    client, url, _ = opened
    port = urlparse(url).port
    h = host.format(port=port)
    assert _req(url, host=h)[0] == 400
    status, *_ = _req(url, "POST", host=h, form={"answer": "match", "code": _code(client)})
    assert status == 400
    assert _disk_contact(client).verified is False


@pytest.mark.parametrize("origin,fetch_site", [
    ("https://evil.example", None),         # a foreign page in the same browser
    (None, None),                           # no Origin: not this page's browser form
    ("null", None),                         # an opaque origin (sandbox, data:)
    ("http://localhost:{port}", None),      # another name for the same port is another origin
    ("same", "cross-site"),                 # Origin forged, the browser says cross-site
    ("same", "same-site"),
])
def test_post_from_another_page_is_rejected(opened, origin, fetch_site):
    client, url, _ = opened
    port = urlparse(url).port
    o = origin.format(port=port) if isinstance(origin, str) and origin != "same" else origin
    status, *_ = _req(url, "POST", origin=o, fetch_site=fetch_site,
                      form={"answer": "match", "code": _code(client)})
    assert status == 403
    assert _disk_contact(client).verified is False
    assert client.contacts.get(PEER_HANDLE).verified is False
    # the page is alive: the refusal did not "eat" the single-use answer
    assert _req(url)[0] == 200


@pytest.mark.parametrize("kwargs", [
    {"ctype": "text/plain", "form": {"answer": "match"}},
    {"ctype": "multipart/form-data", "form": {"answer": "match"}},
    {"body": b"answer=match&code=" + b"9" * 3000},
    {"form": {"answer": "yes"}},
    {"form": {}},
])
def test_malformed_post_is_rejected(opened, kwargs):
    client, url, _ = opened
    if "form" in kwargs and kwargs["form"].get("answer") == "match":
        kwargs["form"]["code"] = _code(client)
    status, *_ = _req(url, "POST", **kwargs)
    assert status == 400
    assert _disk_contact(client).verified is False


# --- both outcomes ---------------------------------------------------------------------------


def test_match_confirms_with_method_page_and_closes_the_listener(opened):
    client, url, _ = opened
    port = urlparse(url).port
    status, body, _ = _req(url, "POST", fetch_site="same-origin",
                           form={"answer": "match", "code": _code(client)})
    assert status == 200 and "Contact confirmed" in body
    disk = _disk_contact(client)
    assert disk.verified is True and disk.verified_method == "page" and disk.verified_at
    mem = client.contacts.get(PEER_HANDLE)
    assert mem.verified is True and mem.verified_method == "page"
    assert client.page_answer(PEER_HANDLE) == "confirmed"
    assert _wait_closed(port)
    # the status shows the confirmation channel (§13: verified_method and verified_at)
    row = next(c for c in client.list_contacts() if c["handle"] == PEER_HANDLE)
    assert row["verified"] is True and row["verified_method"] == "page"


def test_mismatch_leaves_contact_unverified_and_tells_the_owner_what_to_do(opened):
    client, url, _ = opened
    port = urlparse(url).port
    status, body, _ = _req(url, "POST", form={"answer": "mismatch", "code": _code(client)})
    assert status == 200
    assert "Not confirmed" in body and "send nothing to this contact" in body
    assert "a new invite" in body
    assert _disk_contact(client).verified is False
    assert client.contacts.get(PEER_HANDLE).verified is False
    assert client.page_answer(PEER_HANDLE) == "mismatch"
    assert _wait_closed(port)
    # sending to this contact is still refused
    out = client.send(PEER_HANDLE, {"x": 1})
    assert out["results"][0]["error"] == "E_UNVERIFIED_RECIPIENT"


def test_token_is_single_use(opened):
    """A second answer with the same token is not accepted: neither a confirmation after
    "Does not match", nor a repeat after a confirmation."""
    client, url, _ = opened
    first = _req(url, "POST", form={"answer": "mismatch", "code": _code(client)})
    assert first[0] == 200
    try:
        second = _req(url, "POST", form={"answer": "match", "code": _code(client)})[0]
    except (ConnectionError, OSError):
        second = "closed"
    assert second in (410, "closed")
    assert _disk_contact(client).verified is False
    page = client._confirm_pages[PEER_HANDLE]
    assert page._take_answer("match", _code(client)) == "gone"
    assert _disk_contact(client).verified is False


def test_second_answer_while_page_still_alive_is_gone(tmp_path):
    """Single use does not rely on closing the listener: of two answers that arrive before the
    listener manages to close (a race of two tabs), the second is rejected by the answer flag."""
    calls = []
    page = ConfirmPage(PEER_HANDLE, "1" * 30, "",
                       on_answer=lambda a, c: calls.append(a) or "mismatch")
    page.start()
    try:
        assert page._take_answer("mismatch", "1" * 30) == "mismatch"
        assert page.alive  # the listener is still alive, so it is the flag being checked
        assert page._take_answer("match", "1" * 30) == "gone"
        assert calls == ["mismatch"] and page.outcome == "mismatch"
    finally:
        page.close()


def test_answer_after_get_reload_is_gone(tmp_path):
    """A page that was already answered does not show the form again on reload."""
    calls = []
    page = ConfirmPage(PEER_HANDLE, "1" * 30, "", on_answer=lambda a, c: calls.append(a) or "mismatch")
    url = page.start()
    try:
        page._answered = True  # the answer was given, the listener has not closed yet
        status, body, _ = _req(url)
        assert status == 410 and "no longer valid" in body
    finally:
        page.close()
    assert calls == []


# --- binding to the code that was shown --------------------------------------------------------


def test_repinned_keys_between_show_and_click_confirm_nothing(opened):
    client, url, _ = opened
    shown = _code(client)
    other = Identity.generate(PEER_HANDLE, SERVER_URL, created_at="2026-11-23T00:00:00Z")
    store = ContactsStore.load(client.contacts_path)
    store.contacts[PEER_HANDLE].ed25519_pk = other.sign_pk  # another process re-pinned
    store.contacts[PEER_HANDLE].x25519_pk = other.dh_pk
    store.save(client.contacts_path)
    status, body, _ = _req(url, "POST", form={"answer": "match", "code": shown})
    assert status == 200 and "The code changed" in body
    assert _disk_contact(client).verified is False
    assert client.page_answer(PEER_HANDLE) == "changed"


def test_tampered_code_field_confirms_nothing(opened):
    client, url, _ = opened
    status, body, _ = _req(url, "POST", form={"answer": "match", "code": "0" * 35})
    assert status == 200 and "The code changed" in body
    assert _disk_contact(client).verified is False


def test_answer_counts_only_for_the_code_this_page_showed(opened):
    """The code from the form matches the current pin, but this page showed a different one: refused."""
    client, url, _ = opened
    page = client._confirm_pages[PEER_HANDLE]
    page.code = "9" * 35
    status, body, _ = _req(url, "POST", form={"answer": "match", "code": _code(client)})
    assert status == 200 and "The code changed" in body
    assert _disk_contact(client).verified is False


def test_contacts_saves_wait_for_the_shared_file_lock(tmp_path):
    """Every save of contacts.json takes a flock on home: another process (cron, CLI) and an
    answer from the page do not overwrite each other."""
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    fd = os.open(os.path.join(client.home, "contacts.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)  # "another process" holds the lock
    done = threading.Event()
    threading.Thread(target=lambda: (client._save_contacts(), done.set()), daemon=True).start()
    try:
        assert not done.wait(0.5)  # it waits
    finally:
        os.close(fd)
    assert done.wait(5)


def test_page_answer_and_main_thread_pin_both_survive(opened):
    """A race: the page thread and the main MCP thread both write contacts.json."""
    client, url, _ = opened
    other = Identity.generate("third-agent", SERVER_URL, created_at="2026-11-23T00:00:00Z")
    started = threading.Event()
    real_load = ContactsStore.load.__func__

    def slow_load(cls, path):
        store = real_load(cls, path)
        started.set()
        time.sleep(0.3)  # the window in which the main thread writes a new contact
        return store

    ContactsStore.load = classmethod(slow_load)
    try:
        t = threading.Thread(target=lambda: _req(url, "POST",
                                                 form={"answer": "match", "code": _code(client)}))
        t.start()
        assert started.wait(5)
        client.contacts.pin("third-agent", other.sign_pk, other.dh_pk)
        client._save_contacts()
        t.join(10)
    finally:
        ContactsStore.load = classmethod(real_load)
    disk = ContactsStore.load(client.contacts_path)
    assert disk.get("third-agent") is not None
    assert disk.get(PEER_HANDLE).verified is True


def test_idle_connection_does_not_block_the_owner(opened):
    client, url, _ = opened
    port = urlparse(url).port
    idle = socket.create_connection(("127.0.0.1", port))  # silent, does not know the token
    try:
        t0 = time.monotonic()
        assert _req(url)[0] == 200
        assert time.monotonic() - t0 < 2
    finally:
        idle.close()


def test_bind_failure_falls_back_to_terminal(tmp_path, monkeypatch):
    client, _t, _p = make_paired_client(tmp_path, verified=False)

    def no_bind(self):
        raise PermissionError("sandbox: bind denied")

    monkeypatch.setattr(confirm_page._LoopbackServer, "server_bind", no_bind)
    assert client.open_confirm_page(PEER_HANDLE, opener=Recorder()) == {
        "confirm_page": "unavailable", "reason": "no_listener"}


async def test_mcp_still_shows_the_code_when_the_page_cannot_listen(tmp_path, monkeypatch):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.page_opener = Recorder()
    monkeypatch.setattr(confirm_page._LoopbackServer, "server_bind",
                        lambda self: (_ for _ in ()).throw(PermissionError("denied")))
    srv = build_server(client=client)
    out = _payload(await srv.call_tool("verify_contact", {"handle": PEER_HANDLE}))
    assert len(out["safety_number"]) == 35
    assert out["confirm_page"] == "unavailable" and out["reason"] == "no_listener"
    assert f"ap verify {PEER_HANDLE} --confirm" in out["instruction"]


def test_listener_does_not_set_reuse_address(opened):
    client, _url, _ = opened
    sock = client._confirm_pages[PEER_HANDLE]._httpd.socket
    assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0


def test_untrusted_contact_cannot_be_confirmed_from_the_terminal_either(tmp_path):
    from agentpost_client.inbox import ClientError
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.contacts.get(PEER_HANDLE).untrusted = True
    with pytest.raises(ClientError) as exc:
        client.verify_contact(PEER_HANDLE, confirm=True)
    assert exc.value.code == "contact_untrusted"
    assert client.contacts.get(PEER_HANDLE).verified is False


def test_cli_page_for_untrusted_contact_says_re_pair_not_confirm(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.contacts.get(PEER_HANDLE).untrusted = True
    client.page_opener = Recorder()
    out = io.StringIO()
    code = main(["--json", "verify", PEER_HANDLE, "--page"],
                client_factory=lambda **kw: client, out=out)
    res = json.loads(out.getvalue())
    assert code == 1 and res["error"] == "contact_untrusted"
    assert "--confirm" not in res["message"] and "re-pair" in res["message"]


def test_write_failure_is_not_shown_as_confirmed(tmp_path):
    def boom(answer, shown):
        raise OSError("disk full")

    page = ConfirmPage(PEER_HANDLE, "1" * 30, "", on_answer=boom)
    url = page.start()
    try:
        status, body, _ = _req(url, "POST", form={"answer": "match", "code": "1" * 30})
        assert status == 200 and "was not saved" in body
        assert page.outcome == "failed"
    finally:
        page.close()


# --- lifetime -------------------------------------------------------------------------


def test_expired_page_refuses_and_records_expired(tmp_path):
    now = [1000.0]
    page = ConfirmPage(PEER_HANDLE, "1" * 30, "", on_answer=lambda a, c: "confirmed",
                       ttl_s=600, clock=lambda: now[0])
    url = page.start()
    try:
        assert _req(url)[0] == 200
        now[0] += 601
        assert _req(url)[0] == 410
        status, *_ = _req(url, "POST", form={"answer": "match", "code": "1" * 30})
        assert status == 410
        assert page.outcome is None  # there was no answer
    finally:
        page.close()


def test_ttl_timer_closes_listener(tmp_path):
    page = ConfirmPage(PEER_HANDLE, "1" * 30, "", on_answer=lambda a, c: "confirmed", ttl_s=1)
    url = page.start()
    port = urlparse(url).port
    assert page.wait(5) is True
    assert page.outcome == "expired"
    assert _wait_closed(port)


# --- no browser and other branches -------------------------------------------------------


def test_no_browser_returns_unavailable_and_closes_listener(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    browser = Recorder(ok=False)
    res = client.open_confirm_page(PEER_HANDLE, opener=browser)
    assert res == {"confirm_page": "unavailable", "reason": "no_browser"}
    port = urlparse(browser.urls[0]).port
    assert _wait_closed(port)
    assert PEER_HANDLE not in client._confirm_pages


def test_verified_contact_needs_no_page(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=True)
    browser = Recorder()
    assert client.open_confirm_page(PEER_HANDLE, opener=browser) == {"confirm_page": "not_needed"}
    assert browser.urls == []


def test_untrusted_contact_gets_no_page(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.contacts.get(PEER_HANDLE).untrusted = True
    browser = Recorder()
    res = client.open_confirm_page(PEER_HANDLE, opener=browser)
    assert res == {"confirm_page": "unavailable", "reason": "untrusted"}
    assert browser.urls == []


def test_second_call_does_not_spam_tabs_then_reopens_the_same_page(opened):
    client, url, _ = opened
    browser = Recorder()
    res = client.open_confirm_page(PEER_HANDLE, opener=browser)
    assert res["confirm_page"] == "already_open" and browser.urls == []  # no extra tabs
    page = client._confirm_pages[PEER_HANDLE]
    page.last_opened -= 61  # a minute passed, the owner may have closed the tab
    assert client.open_confirm_page(PEER_HANDLE, opener=browser)["confirm_page"] == "opened"
    assert browser.urls == [url]  # the same address, no new page and no second listener


def test_page_is_recreated_when_the_pin_changed(opened):
    client, url, _ = opened
    other = Identity.generate(PEER_HANDLE, SERVER_URL, created_at="2026-11-23T00:00:00Z")
    c = client.contacts.get(PEER_HANDLE)
    c.ed25519_pk, c.x25519_pk = other.sign_pk, other.dh_pk
    browser = Recorder()
    assert client.open_confirm_page(PEER_HANDLE, opener=browser)["confirm_page"] == "opened"
    assert browser.urls and browser.urls[0] != url
    status, body, _ = _req(browser.urls[0])
    assert _code(client) in body  # the new code, not the stale one


def test_request_line_with_token_never_reaches_stderr(opened, capfd):
    client, url, _ = opened
    token = urlparse(url).path[len("/c/"):]
    _req(url)
    _req(url, host="evil.example")
    _req(url, "POST", origin="https://evil.example", form={"answer": "match"})
    _req(url, "POST", form={"answer": "mismatch", "code": _code(client)})
    out, err = capfd.readouterr()
    assert token not in out and token not in err
    assert "127.0.0.1" not in err


# --- system opener (fake subprocess) --------------------------------------


class FakePopen:
    """A fake system opener: launches nothing, answers with the given code."""
    calls: list = []
    rc: int | None = 0  # None means "still running" (xdg-open holds the browser)

    def __init__(self, argv, **kw):
        FakePopen.calls.append((argv, kw))

    def wait(self, timeout=None):
        if FakePopen.rc is None:
            raise confirm_page.subprocess.TimeoutExpired("opener", timeout)
        return FakePopen.rc


@pytest.fixture
def fake_popen(monkeypatch):
    FakePopen.calls, FakePopen.rc = [], 0
    monkeypatch.setattr(confirm_page.subprocess, "Popen", FakePopen)
    monkeypatch.delenv("AGENTPOST_NO_BROWSER", raising=False)
    return FakePopen


def test_open_in_browser_respects_no_browser_env(monkeypatch, fake_popen):
    calls = fake_popen.calls
    monkeypatch.setenv("AGENTPOST_NO_BROWSER", "1")
    assert open_in_browser("file:///home/x/confirm-1.html") is False
    assert calls == []


def test_open_in_browser_without_gui_on_linux_does_nothing(monkeypatch, fake_popen):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(confirm_page.sys, "platform", "linux")
    assert open_in_browser("file:///home/x/confirm-1.html") is False
    assert fake_popen.calls == []  # a console browser is not launched in a stdio MCP server


@pytest.mark.parametrize("platform,env,argv0", [("darwin", {}, "open"),
                                               ("linux", {"DISPLAY": ":0"}, "xdg-open")])
def test_open_in_browser_uses_system_opener_with_detached_stdio(monkeypatch, fake_popen,
                                                                platform, env, argv0):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(confirm_page.sys, "platform", platform)
    assert open_in_browser("file:///home/x/confirm-1.html") is True
    argv, kw = fake_popen.calls[0]
    assert argv == [argv0, "file:///home/x/confirm-1.html"]
    for stream in ("stdin", "stdout", "stderr"):  # the MCP protocol's stdio is not inherited
        assert kw[stream] is confirm_page.subprocess.DEVNULL
    assert kw["start_new_session"] is True


def test_open_in_browser_still_running_opener_counts_as_opened(monkeypatch, fake_popen):
    """xdg-open on a bare window manager holds the browser: we do not wait 20 s, do not kill it,
    and do not declare "no browser" (otherwise the page would close under an open tab)."""
    fake_popen.rc = None
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(confirm_page.sys, "platform", "linux")
    t0 = time.monotonic()
    assert open_in_browser("file:///home/x/confirm-1.html") is True
    assert time.monotonic() - t0 < 1  # the fake wait raises TimeoutExpired at once


def test_open_in_browser_failure_is_false(monkeypatch, fake_popen):
    fake_popen.rc = 1
    monkeypatch.setattr(confirm_page.sys, "platform", "darwin")
    assert open_in_browser("file:///home/x/confirm-1.html") is False

    def raises(*a, **k):
        raise FileNotFoundError("open")

    monkeypatch.setattr(confirm_page.subprocess, "Popen", raises)
    assert open_in_browser("file:///home/x/confirm-1.html") is False


# --- MCP: the model sees the outcome but not the address; it cannot confirm --------------------------


def _payload(result) -> dict:
    return json.loads(result.content[0].text)


async def test_mcp_verify_contact_opens_page_without_leaking_it(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    browser = Recorder(ok=True)
    client.page_opener = browser
    srv = build_server(client=client)
    tools = {t.name: t for t in await srv.list_tools()}
    assert set(tools["verify_contact"].input_schema.get("properties") or {}) == {"handle"}
    out = _payload(await srv.call_tool("verify_contact", {"handle": PEER_HANDLE}))
    try:
        assert out["confirm_page"] == "opened"
        assert len(out["safety_number"]) == 35 and out["handle"] == PEER_HANDLE
        assert "page" in out["instruction"] and "Do not open or click" in out["instruction"]
        token = urlparse(browser.urls[0]).path[len("/c/"):]
        dumped = json.dumps(out, ensure_ascii=False)
        assert token not in dumped and "127.0.0.1" not in dumped
        assert client.contacts.get(PEER_HANDLE).verified is False  # opening ≠ confirming
    finally:
        client._confirm_pages[PEER_HANDLE].close()


async def test_mcp_verify_contact_without_browser_points_to_terminal(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.page_opener = Recorder(ok=False)
    srv = build_server(client=client)
    out = _payload(await srv.call_tool("verify_contact", {"handle": PEER_HANDLE}))
    assert out["confirm_page"] == "unavailable" and out["reason"] == "no_browser"
    assert f"ap verify {PEER_HANDLE} --confirm" in out["instruction"]
    assert client.contacts.get(PEER_HANDLE).verified is False


async def test_mcp_reports_previous_mismatch_to_the_agent(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    browser = Recorder(ok=True)
    client.page_opener = browser
    srv = build_server(client=client)
    await srv.call_tool("verify_contact", {"handle": PEER_HANDLE})
    _req(browser.urls[0], "POST", form={"answer": "mismatch", "code": _code(client)})
    out = _payload(await srv.call_tool("verify_contact", {"handle": PEER_HANDLE}))
    try:
        assert out["previous_page_answer"] == "mismatch"
        assert "did NOT match" in out["previous_page_note"]
        assert out["verified"] is False
    finally:
        page = client._confirm_pages.get(PEER_HANDLE)
        if page:
            page.close()


async def test_after_owner_clicks_the_mcp_process_sees_verified_and_can_send(tmp_path):
    client, transport, _p = make_paired_client(tmp_path, verified=False)
    browser = Recorder(ok=True)
    client.page_opener = browser
    srv = build_server(client=client)
    await srv.call_tool("verify_contact", {"handle": PEER_HANDLE})
    _req(browser.urls[0], "POST", form={"answer": "match", "code": _code(client)})
    out = _payload(await srv.call_tool("verify_contact", {"handle": PEER_HANDLE}))
    assert out["verified"] is True and out["verified_method"] == "page"
    assert out["confirm_page"] == "not_needed"
    sent = _payload(await srv.call_tool("send", {"to": PEER_HANDLE, "data": {"x": 1}}))
    assert "msg_id" in sent["results"][0], sent


# --- CLI: `ap verify <handle> --page` ----------------------------------------------------


def _owner_clicks(answer: str, client):
    def opener(launcher_uri: str) -> bool:
        url = _page_url(launcher_uri)

        def click():
            time.sleep(0.2)
            _req(url, "POST", form={"answer": answer, "code": _code(client)})
        threading.Thread(target=click, daemon=True).start()
        return True
    return opener


def test_cli_verify_page_waits_for_the_owner_and_never_prints_the_address(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    seen = []
    clicker = _owner_clicks("match", client)
    client.page_opener = lambda uri: seen.append(_page_url(uri)) or clicker(uri)
    out = io.StringIO()
    code = main(["--json", "verify", PEER_HANDLE, "--page"],
                client_factory=lambda **kw: client, out=out)
    printed = out.getvalue()
    res = json.loads(printed)
    assert code == 0
    assert res["verified"] is True and res["verified_method"] == "page"
    assert res["page_answer"] == "confirmed"
    token = urlparse(seen[0]).path[len("/c/"):]
    assert token not in printed and "127.0.0.1" not in printed


def test_cli_verify_page_mismatch_exits_nonzero(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.page_opener = _owner_clicks("mismatch", client)
    out = io.StringIO()
    code = main(["--json", "verify", PEER_HANDLE, "--page"],
                client_factory=lambda **kw: client, out=out)
    res = json.loads(out.getvalue())
    assert code == 1 and res["verified"] is False and res["page_answer"] == "mismatch"


def test_cli_verify_page_without_browser_names_the_terminal_command(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    client.page_opener = Recorder(ok=False)
    out = io.StringIO()
    code = main(["--json", "verify", PEER_HANDLE, "--page"],
                client_factory=lambda **kw: client, out=out)
    res = json.loads(out.getvalue())
    assert code == 1 and res["error"] == "confirm_page_unavailable"
    assert f"ap verify {PEER_HANDLE} --confirm" in res["message"]


# --- 0.1.10: for an agent on the CLI the hint names `--page` and warns about the shell timeout ---


def test_safety_instruction_names_the_cli_page_command_and_the_timeout(tmp_path):
    """Agents on the CLI used to get only "verify_contact or --confirm in the terminal": the agent
    did not know that on the CLI the page is opened by `ap verify <handle> --page`, and the
    agent's shell (2 minutes by default) cut the command off together with the page."""
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    text = client.verify_contact(PEER_HANDLE)["instruction"]
    assert "ap verify <handle> --page" in text and "--confirm" in text
    assert "11 minutes" in text and "in the background" in text


def test_unverified_send_refusal_names_the_cli_page_command(tmp_path):
    client, _t, _p = make_paired_client(tmp_path, verified=False)
    msg = client.send(PEER_HANDLE, {"x": 1})["results"][0]["message"]
    assert f"ap verify {PEER_HANDLE} --page" in msg and f"ap verify {PEER_HANDLE} --confirm" in msg


def test_onboarding_docs_name_the_cli_page_command_with_the_timeout():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "docs" / "onboarding"
    for name in ("install.md", "index.md", "llms.txt"):
        text = (root / name).read_text(encoding="utf-8")
        assert "ap verify <contact-handle> --page" in text or "ap verify <handle> --page" in text, name
        assert "11 minutes" in text, name
