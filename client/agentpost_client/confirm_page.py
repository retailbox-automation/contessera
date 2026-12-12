"""One-time contact confirmation page on the owner's computer.

Why. Confirming the safety number comparison is the OWNER's action, not the model's
(protocol §13). The terminal (`ap verify <handle> --confirm`) used to be the only channel;
people without a terminal had no way to confirm.

How. The client itself starts the page on 127.0.0.1 (random port, a 256-bit token in the
path) and opens it in the owner's browser. The page address is NOT returned to the model,
not printed and not logged: the agent only gets "opened" / "could not". The page shows the
handle and the 30 digits computed by this client from its own pins (the server takes no
part in confirmation, §14.4), and two buttons: "Code matches, confirm" and "Does not match".

What the page does not prove (honestly, same as the CLI): an agent that controls the
owner's browser (or has a shell) can technically click by itself. Only the instruction holds
it back: the same class of risk as `ap verify --confirm` without a TTY check.

Invite mode (protocol §14.5): a contact whose client proved it came through this owner's AP1
invite. No digits: "Is this Ivan? ✓ Came through your invitation link" and the buttons
"Yes, it's Ivan" / "No, I don't know them". The name is the one the owner gave the invite,
not the one the newcomer calls themselves. The check mark is set by the client from a
matching HMAC; the page only shows it.

Protections: 127.0.0.1 only; `Host` exactly `127.0.0.1:<port>` (DNS rebinding); POST only
with the `Origin` of this same page and `Sec-Fetch-Site: same-origin` if the browser sent it
(a request from another site in the same browser does not pass); the token is compared in
constant time; the answer is one-time, the page lives `ttl_s` and closes together with the
listener after an answer or expiry; the confirmation is bound to the code shown: if the pin
changed, it is refused. The page is plain HTML with no scripts or external resources, CSP
`default-src 'none'`.
"""

from __future__ import annotations

import hmac
import html
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs

#: How long to wait for the system opener: `open` returns at once, `xdg-open` on bare window
#: managers keeps the browser in the foreground; we neither wait for it nor kill it.
_OPENER_WAIT_S = 3

#: How long the page lives: enough to call the other side and compare the code.
DEFAULT_TTL_S = 600

#: POST body limit: the form carries two short fields.
_MAX_BODY = 2048

#: The owner's answers on the page.
ANSWER_MATCH = "match"
ANSWER_MISMATCH = "mismatch"

#: Page modes: comparing 30 digits, and confirming by invite (§14.5).
MODE_CODE = "code"
MODE_INVITE = "invite"


def open_in_browser(url: str) -> bool:
    """Open the address in the owner's browser. True: the browser started; False: nowhere to open.

    What arrives here is the address of a launcher FILE (`ConfirmPage.write_launcher`), not of
    the page with the token: process arguments are visible to other users of the machine (`ps`,
    /proc/*/cmdline).

    Not `webbrowser`: without a graphical session it starts a console browser (lynx, w3m)
    right inside the MCP server process, whose stdin/stdout is the MCP protocol. Here only the
    system opener is used, detached from the process's stdio and session, and only with a GUI.
    `AGENTPOST_NO_BROWSER=1`: the owner forbids opening (the terminal path)."""
    if os.environ.get("AGENTPOST_NO_BROWSER"):
        return False

    def _run(argv: list[str]) -> bool:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            return proc.wait(timeout=_OPENER_WAIT_S) == 0
        except subprocess.TimeoutExpired:
            return True  # the opener still holds the browser, so it has started

    try:
        if sys.platform == "darwin":
            return _run(["open", url])
        if sys.platform.startswith("win"):  # pragma: no cover: not our CI platform
            os.startfile(url)  # type: ignore[attr-defined]
            return True
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            return _run(["xdg-open", url])
    except (OSError, subprocess.SubprocessError):
        return False
    return False  # no graphical session: cloud, VM, server


def _group(code: str) -> str:
    return " ".join(code.split())


class _LoopbackServer(ThreadingHTTPServer):
    """Page listener: a thread per connection (one silent connection does not block the
    owner), no SO_REUSEADDR (on Windows it would let a second process take the same port and
    get the request line with the token), SO_EXCLUSIVEADDRUSE on Windows."""

    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self) -> None:
        excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if excl is not None:  # pragma: no cover: Windows only
            self.socket.setsockopt(socket.SOL_SOCKET, excl, 1)
        super().server_bind()


_STYLE = """
:root{color-scheme:light dark;--bg:#fafaf9;--fg:#18181b;--mute:#52525b;--line:#d4d4d8;
--ok:#166534;--okbg:#dcfce7;--bad:#991b1b;--badbg:#fee2e2;--btn:#18181b;--btnfg:#fafaf9}
@media (prefers-color-scheme:dark){:root{--bg:#111316;--fg:#f4f4f5;--mute:#a1a1aa;
--line:#3f3f46;--ok:#86efac;--okbg:#14532d;--bad:#fca5a5;--badbg:#7f1d1d;--btn:#f4f4f5;
--btnfg:#111316}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:640px;margin:0 auto;padding:32px 16px}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--mute);font-size:14px;margin:0 0 24px}
.who{font-size:20px;font-weight:600;word-break:break-all}
.code{font:600 26px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
letter-spacing:.04em;padding:16px;border:1px solid var(--line);border-radius:10px;
margin:8px 0 16px;word-spacing:.3em}
p{margin:0 0 12px}.mute{color:var(--mute);font-size:14px}
form{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0}
button{font:inherit;font-weight:600;padding:12px 18px;border-radius:10px;cursor:pointer;
border:1px solid var(--line);background:transparent;color:var(--fg)}
button.yes{background:var(--btn);color:var(--btnfg);border-color:var(--btn)}
.box{padding:16px;border-radius:10px;margin:16px 0}.ok{background:var(--okbg);color:var(--ok)}
.bad{background:var(--badbg);color:var(--bad)}
"""


def _page(title: str, body: str) -> bytes:
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
            f"<body><main>{body}</main></body></html>").encode("utf-8")


def render_form(handle: str, code: str, established_at: str, expires_min: int) -> bytes:
    h = html.escape(handle)
    paired = (f"<p class=\"mute\">Paired: {html.escape(established_at)} (UTC).</p>"
              if established_at else "")
    body = (
        "<h1>Contact confirmation</h1>"
        "<p class=\"sub\">Agent Post · Contessera: a page of your own client on this computer</p>"
        f"<p>Contact</p><p class=\"who\">{h}</p>"
        "<p>Safety code</p>"
        f"<div class=\"code\">{html.escape(_group(code))}</div>"
        f"<p>Compare <b>handle {h}</b> and <b>all 30 digits</b> with the owner of {h} over another "
        "channel: by voice or in a different messenger, but not where the invite came from.</p>"
        f"{paired}"
        "<form method=\"post\">"
        f"<input type=\"hidden\" name=\"code\" value=\"{html.escape(code)}\">"
        "<button class=\"yes\" type=\"submit\" name=\"answer\" value=\"match\">"
        "Code matches, confirm</button>"
        "<button type=\"submit\" name=\"answer\" value=\"mismatch\">Does not match</button>"
        "</form>"
        "<p class=\"mute\">The owner clicks, not the agent. Until the contact is confirmed, the "
        "agent does not send it messages, and its incoming messages are hidden. The page is "
        f"one-time and closes in {expires_min} min.</p>"
        "<p class=\"mute\">Confirm only if the handle and all 30 digits match what the other "
        "owner reads to you over a separate channel.</p>"
    )
    return _page(f"Contact confirmation {handle}", body)


def render_result(kind: str, handle: str) -> bytes:
    h = html.escape(handle)
    if kind == "confirmed":
        body = ("<h1>Contact confirmed</h1>"
                f"<div class=\"box ok\">You confirmed contact <b>{h}</b> on this page.</div>"
                "<p>The agent can now send it messages and sees its incoming messages. You can "
                "close this tab and go back to the agent.</p>")
    elif kind == "mismatch":
        body = ("<h1>Not confirmed</h1>"
                f"<div class=\"box bad\">You answered that the code did not match. Contact <b>{h}</b> "
                "stays unconfirmed.</div>"
                "<p>What to do: send nothing to this contact. Tell the agent the code did not "
                "match. This may mean the connection was intercepted. Contact the other side "
                "over a trusted channel and agree on a new invite.</p>")
    elif kind == "changed":
        body = ("<h1>The code changed</h1>"
                f"<div class=\"box bad\">The keys of contact <b>{h}</b> changed after this "
                "page opened. Nothing was confirmed.</div>"
                "<p>Ask the agent to show the code again and compare it again.</p>")
    elif kind == "failed":
        body = ("<h1>Could not save</h1>"
                f"<div class=\"box bad\">The confirmation of contact <b>{h}</b> was not saved. "
                "Nothing was confirmed.</div>"
                "<p>Ask the agent to show the code again: a new page will open. If it happens "
                "again, confirm with the command in the terminal.</p>")
    else:  # gone
        body = ("<h1>This page is no longer valid</h1>"
                "<p>It is one-time: it was answered or it expired. If the contact is not "
                "confirmed yet, ask the agent to show the code again: a new page will "
                "open.</p>")
    return _page("Agent Post", body)


_INVITE_STYLE = """
:root{color-scheme:light dark;--bg:#f3f6fc;--card:#fff;--fg:#0f172a;--mute:#64748b;
--line:#e2e8f0;--blue:#2563eb;--blue2:#1d4ed8;--sq:#93c5fd;--okfg:#15803d;--okbg:#e7f7ec;
--badfg:#b91c1c;--badbg:#fdecec;--shadow:0 12px 40px rgba(37,99,235,.10)}
@media (prefers-color-scheme:dark){:root{--bg:#0b1220;--card:#111a2e;--fg:#e8eefc;
--mute:#94a3b8;--line:#22304d;--blue:#3b82f6;--blue2:#60a5fa;--sq:#1e40af;--okfg:#86efac;
--okbg:#0f2e1d;--badfg:#fca5a5;--badbg:#3b1212;--shadow:none}}
*{box-sizing:border-box}html,body{margin:0}
body{background:var(--bg);color:var(--fg);min-height:100vh;
font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:18px 24px}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:22px;letter-spacing:-.01em}
.mark{display:grid;grid-template-columns:11px 11px;gap:3px}
.mark i{display:block;width:11px;height:11px;border-radius:3px;background:var(--blue)}
.mark i:nth-child(2),.mark i:nth-child(3){background:var(--sq)}
.dot{color:var(--blue)}
.lang{font-size:14px;color:var(--mute)}.lang a{color:var(--mute);text-decoration:none;
padding:3px 9px;border-radius:999px}.lang a.on{color:var(--blue);background:rgba(37,99,235,.10);
font-weight:600}
main{max-width:720px;margin:0 auto;padding:24px 16px 48px;text-align:center}
h1{font-size:44px;line-height:1.15;margin:24px 0 28px;letter-spacing:-.02em}
h1 .b{color:var(--blue)}
.row{position:relative;display:flex;justify-content:center}
.mine{position:absolute;left:0;top:50%;transform:translateY(-50%);border:1px solid var(--line);
background:var(--card);border-radius:12px;padding:6px 12px;font-size:13px;text-align:left;
color:var(--mute)}.mine b{display:block;color:var(--fg);font-weight:600}
.mine code{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.card{display:flex;align-items:center;gap:22px;background:var(--card);border-radius:20px;
padding:22px 28px;box-shadow:var(--shadow);border:1px solid var(--line);text-align:left;
max-width:540px;width:100%}
.av{flex:none;width:84px;height:84px;border-radius:50%;display:flex;align-items:center;
justify-content:center;font-size:40px;font-weight:700;color:#fff;
background:radial-gradient(circle at 35% 30%,#bfdbfe,#3b82f6 70%)}
.name{font-size:28px;font-weight:700;line-height:1.2;word-break:break-word}
.handle{font:15px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--mute);
margin:2px 0 10px;word-break:break-all}
.pill{display:inline-block;background:var(--okbg);color:var(--okfg);border-radius:999px;
padding:4px 12px;font-size:14px;font-weight:600;white-space:nowrap}
form{display:flex;flex-direction:column;align-items:center;gap:6px;margin:30px 0 8px}
button{font:inherit;cursor:pointer;border:0;background:transparent;color:var(--mute);
padding:10px 18px;border-radius:12px;font-size:17px}
button.yes{background:var(--blue);color:#fff;font-weight:700;font-size:20px;width:100%;
max-width:360px;padding:15px 22px}
button.yes:hover{background:var(--blue2)}button.no:hover{color:var(--fg)}
.foot{color:var(--mute);font-size:14px;margin:10px 0 0}
.fine{color:var(--mute);font-size:12px;margin:28px auto 0;max-width:520px}
.box{display:inline-block;padding:14px 18px;border-radius:12px;margin:8px 0 16px;text-align:left}
.ok{background:var(--okbg);color:var(--okfg)}.bad{background:var(--badbg);color:var(--badfg)}
p{margin:0 0 12px}
@media (max-width:640px){h1{font-size:34px;margin-top:8px}.mine{display:none}
.card{flex-direction:column;text-align:center;gap:12px;padding:22px 18px}
.name{font-size:24px}.pill{white-space:normal}}
"""

#: Texts of the invite page by language: Russian (the default) and English (`?lang=en`).
_TEXTS = {
    "ru": {
        "title": "Это {first}?", "came": "✓ Пришёл по вашей ссылке-приглашению",
        "yes": "Да, это {first}", "no": "Нет, я его не знаю",
        "foot": "Агенты начнут переписываться после вашего ответа.",
        "mine": "Ваш агент",
        "fine": ("Страница вашего клиента на этом компьютере. Отвечает владелец, а не агент. "
                 "Одноразовая, закроется через {minutes} мин."),
        "ok_h": "Готово", "ok": "{name} в контактах. Агенты могут переписываться.",
        "ok_p": "Вкладку можно закрыть.",
        "no_h": "Не подключено",
        "no_b": "Вы ответили «Нет, я его не знаю». Агент {handle} не подтверждён, ваш агент ему "
                "не пишет.",
        "no_p": ("Скажите {first} по другому каналу, что его приглашение принял кто-то другой, и "
                 "пригласите заново."),
        "ch_h": "Ничего не подтверждено",
        "ch_b": "Подключение {handle} изменилось с момента, как открылась эта страница.",
        "ch_p": "Попросите агента открыть страницу заново.",
        "fail_h": "Не получилось записать",
        "fail_b": "Ответ про {handle} не записался. Ничего не подтверждено.",
        "fail_p": "Попросите агента открыть страницу заново.",
        "gone_h": "Страница больше не действует",
        "gone_p": ("Она одноразовая: ответ уже дан или вышло время. Если контакт ещё не "
                   "подтверждён, попросите агента открыть её снова."),
    },
    "en": {
        "title": "Is this {first}?", "came": "✓ Came through your invitation link",
        "yes": "Yes, it's {first}", "no": "No, I don't know them",
        "foot": "The agents start messaging after you answer.",
        "mine": "Your agent",
        "fine": ("A page of your own client on this computer. The owner answers, not the agent. "
                 "One-time, closes in {minutes} min."),
        "ok_h": "Done", "ok": "{name} is in your contacts. The agents can message each other.",
        "ok_p": "You can close this tab.",
        "no_h": "Not connected",
        "no_b": "You answered “No, I don't know them”. Agent {handle} is not confirmed; your "
                "agent will not message it.",
        "no_p": ("Tell {first} over another channel that someone else used the invitation, and "
                 "invite them again."),
        "ch_h": "Nothing was confirmed",
        "ch_b": "The connection with {handle} changed after this page opened.",
        "ch_p": "Ask the agent to open the page again.",
        "fail_h": "Could not save",
        "fail_b": "The answer about {handle} was not saved. Nothing was confirmed.",
        "fail_p": "Ask the agent to open the page again.",
        "gone_h": "This page is no longer valid",
        "gone_p": ("It is one-time: it was answered or it expired. If the contact is not "
                   "confirmed yet, ask the agent to open it again."),
    },
}


def _first(name: str, handle: str) -> str:
    return name.split()[0] if name.split() else handle


def _invite_page(title: str, body: str, lang: str, path: str) -> bytes:
    p = html.escape(path)
    switch = (f"<nav class=\"lang\"><a href=\"{p}\" class=\"{'on' if lang == 'ru' else ''}\">RU</a>"
              f"|<a href=\"{p}?lang=en\" class=\"{'on' if lang == 'en' else ''}\">EN</a></nav>"
              if path else "")
    return (f"<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{html.escape(title)}</title><style>{_INVITE_STYLE}</style></head><body>"
            "<header><div class=\"logo\"><span class=\"mark\"><i></i><i></i><i></i><i></i>"
            "</span><span>contessera<span class=\"dot\">.</span></span></div>"
            f"{switch}</header><main>{body}</main></body></html>").encode("utf-8")


def render_invite_form(handle: str, name: str, own_handle: str, code: str, expires_min: int,
                       lang: str = "ru", path: str = "") -> bytes:
    t = _TEXTS.get(lang, _TEXTS["ru"])
    first = _first(name, handle)
    shown = html.escape(name or handle)
    initial = html.escape((name or handle)[:1].upper())
    mine = (f"<div class=\"mine\"><b>{html.escape(t['mine'])}</b>"
            f"<code>{html.escape(own_handle)}</code></div>" if own_handle else "")
    title_html = html.escape(t["title"]).replace(
        html.escape("{first}"), f"<span class=\"b\">{html.escape(first)}</span>")
    body = (
        f"<h1>{title_html}</h1>"
        f"<div class=\"row\">{mine}<div class=\"card\"><div class=\"av\">{initial}</div><div>"
        f"<div class=\"name\">{shown}</div><div class=\"handle\">{html.escape(handle)}</div>"
        f"<span class=\"pill\">{html.escape(t['came'])}</span></div></div></div>"
        "<form method=\"post\">"
        f"<input type=\"hidden\" name=\"code\" value=\"{html.escape(code)}\">"
        f"<input type=\"hidden\" name=\"lang\" value=\"{html.escape(lang)}\">"
        "<button class=\"yes\" type=\"submit\" name=\"answer\" value=\"match\">"
        f"{html.escape(t['yes'].format(first=first))}</button>"
        "<button class=\"no\" type=\"submit\" name=\"answer\" value=\"mismatch\">"
        f"{html.escape(t['no'])}</button></form>"
        f"<p class=\"foot\">{html.escape(t['foot'])}</p>"
        f"<p class=\"fine\">{html.escape(t['fine'].format(minutes=expires_min))}</p>"
    )
    return _invite_page(t["title"].format(first=first), body, lang, path)


def render_invite_result(kind: str, handle: str, name: str, lang: str = "ru") -> bytes:
    t = _TEXTS.get(lang, _TEXTS["ru"])
    first = _first(name, handle)
    shown = name or handle
    e = html.escape
    if kind == "confirmed":
        head, box, cls, para = t["ok_h"], t["ok"].format(name=shown), "ok", t["ok_p"]
    elif kind == "declined":
        head, box, cls, para = (t["no_h"], t["no_b"].format(handle=handle), "bad",
                                t["no_p"].format(first=first))
    elif kind == "changed":
        head, box, cls, para = t["ch_h"], t["ch_b"].format(handle=handle), "bad", t["ch_p"]
    elif kind == "failed":
        head, box, cls, para = t["fail_h"], t["fail_b"].format(handle=handle), "bad", t["fail_p"]
    else:  # gone
        return _invite_page(t["gone_h"], f"<h1>{e(t['gone_h'])}</h1><p>{e(t['gone_p'])}</p>",
                            lang, "")
    body = f"<h1>{e(head)}</h1><div class=\"box {cls}\">{e(box)}</div><p>{e(para)}</p>"
    return _invite_page(head, body, lang, "")


class ConfirmPage:
    """One page, one contact, one answer.

    `on_answer(answer, shown_code) -> str` is called in the listener thread and returns the
    outcome: "confirmed" | "mismatch" | "changed" (an exception in it means "failed"). The
    client decides whether to record: it recomputes the code from the current pin and
    compares it with the one shown."""

    def __init__(self, handle: str, code: str, established_at: str,
                 on_answer: Callable[[str, str], str], ttl_s: int = DEFAULT_TTL_S,
                 clock: Callable[[], float] = time.monotonic, mode: str = MODE_CODE,
                 name: str = "", own_handle: str = ""):
        self.handle = handle
        self.code = code
        self.established_at = established_at
        #: MODE_INVITE: "Is this <name>?" without digits (§14.5); code stays a hidden form
        #: field: the confirmation is still bound to the pin the page showed.
        self.mode = mode if mode in (MODE_CODE, MODE_INVITE) else MODE_CODE
        self.name = name
        self.own_handle = own_handle
        self._on_answer = on_answer
        self.ttl_s = ttl_s
        self._clock = clock
        self._token = secrets.token_urlsafe(32)
        self._lock = threading.Lock()
        self._answered = False
        self._closed = threading.Event()
        self.outcome: str | None = None  # confirmed | mismatch | declined | changed | failed | expired
        self._httpd: ThreadingHTTPServer | None = None
        self._deadline = 0.0
        self._timer: threading.Timer | None = None
        self._launcher: str | None = None
        #: when the page was last opened in the browser (the process's monotonic clock)
        self.last_opened = 0.0

    # --- lifecycle ---

    def start(self) -> str:
        """Start the listener on 127.0.0.1 and return the page address. The address is a
        secret: the caller gives it only to the browser opener, never to the model or output."""
        page = self

        class Handler(_Handler):
            owner = page

        httpd = _LoopbackServer(("127.0.0.1", 0), Handler)
        httpd.timeout = 5
        httpd.handle_error = lambda request, client_address: None  # no tracebacks to stderr
        self._httpd = httpd
        self._deadline = self._clock() + self.ttl_s
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.2},
                         name=f"agentpost-confirm-{self.handle}", daemon=True).start()
        self._timer = threading.Timer(self.ttl_s, self._expire)
        self._timer.daemon = True
        self._timer.start()
        return self.url

    @property
    def port(self) -> int:
        return self._httpd.server_address[1] if self._httpd else 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/c/{self._token}"

    @property
    def alive(self) -> bool:
        return not self._closed.is_set() and self._clock() < self._deadline

    def write_launcher(self, directory: str) -> str:
        """A 0600 launcher file with a link to the page; return its file:// address.

        The opener gets the address of the file, not of the page: the token never gets into
        the arguments of processes (`open`, `xdg-open`, a browser on cold start) that other
        users of the machine can see. The file is in the owner's directory and is deleted
        on the first page view and on close. Jupyter does the same (the `*-open.html` file)."""
        self._drop_launcher()
        fd, path = tempfile.mkstemp(prefix="confirm-", suffix=".html", dir=directory)
        try:
            os.write(fd, ("<!doctype html><meta charset=\"utf-8\">"
                          "<meta name=\"referrer\" content=\"no-referrer\">"
                          f"<meta http-equiv=\"refresh\" content=\"0;url={html.escape(self.url)}\">"
                          "<title>Agent Post</title><p>Opening the contact confirmation page...</p>"
                          ).encode("utf-8"))
        finally:
            os.close(fd)
        self._launcher = path
        return Path(path).as_uri()

    def _drop_launcher(self) -> None:
        path, self._launcher = self._launcher, None
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass

    def wait(self, timeout: float | None = None) -> bool:
        return self._closed.wait(timeout)

    def _expire(self) -> None:
        with self._lock:
            if self.outcome is None:
                self.outcome = "expired"
        self.close()

    def close(self) -> None:
        """Close the page and the listener. Safe to call from any thread, and more than once."""
        if self._closed.is_set():
            return
        self._closed.set()
        self._drop_launcher()
        if self._timer is not None:
            self._timer.cancel()
        httpd = self._httpd
        if httpd is not None:
            # shutdown() waits for serve_forever to exit: from the listener thread that is a
            # deadlock, so always in a separate thread.
            def _stop() -> None:
                httpd.shutdown()
                httpd.server_close()
            threading.Thread(target=_stop, daemon=True).start()

    # --- request checks ---

    def _token_ok(self, path: str) -> bool:
        prefix = "/c/"
        path = path.split("?", 1)[0]
        if not path.startswith(prefix):
            return False
        return hmac.compare_digest(path[len(prefix):].encode(), self._token.encode())

    def _host_ok(self, host: str | None) -> bool:
        return host == f"127.0.0.1:{self.port}"

    def _same_origin_post(self, origin: str | None, fetch_site: str | None) -> bool:
        if origin != f"http://127.0.0.1:{self.port}":
            return False
        return fetch_site in (None, "same-origin")

    def _take_answer(self, answer: str, shown_code: str) -> str:
        """Exactly one answer per page; the second and later get "gone".
        The answer counts only for the code this page showed."""
        with self._lock:
            if self._answered or not self.alive:
                return "gone"
            self._answered = True
        if not hmac.compare_digest(shown_code.encode(), self.code.encode()):
            with self._lock:
                self.outcome = "changed"
            return "changed"
        try:
            kind = self._on_answer(answer, shown_code)
        except Exception:  # noqa: BLE001 - a failed write must not look like a confirmation
            kind = "failed"
        with self._lock:
            self.outcome = kind
        return kind


class _Handler(BaseHTTPRequestHandler):
    owner: ConfirmPage
    server_version = "agentpost-confirm"
    sys_version = ""
    timeout = 5
    protocol_version = "HTTP/1.0"

    # The page address is a secret: the request line with the token must not get into stderr,
    # which the MCP host writes to its logs.
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        # same-origin: the address with the token does not leave in a Referer, and the browser
        # does send its own form's Origin (with no-referrer it would have sent "null").
        self.send_header("Referrer-Policy", "same-origin")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _gate(self) -> bool:
        page = self.owner
        if not page._host_ok(self.headers.get("Host")):
            self._send(400)
            return False
        if not page._token_ok(self.path):
            self._send(404)
            return False
        if not page.alive:
            self._send(410, self._result("gone"))
            return False
        return True

    def _lang(self) -> str:
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        return "en" if parse_qs(query).get("lang") == ["en"] else "ru"

    def _result(self, kind: str, lang: str = "ru") -> bytes:
        page = self.owner
        if page.mode == MODE_INVITE:
            return render_invite_result(kind, page.handle, page.name, lang)
        return render_result(kind, page.handle)

    def do_GET(self) -> None:  # noqa: N802
        if not self._gate():
            return
        page = self.owner
        lang = self._lang()
        if page._answered:
            self._send(410, self._result("gone", lang))
            return
        remaining = max(1, int((page._deadline - page._clock()) // 60))
        if page.mode == MODE_INVITE:
            body = render_invite_form(page.handle, page.name, page.own_handle, page.code,
                                      remaining, lang, self.path.split("?", 1)[0])
        else:
            body = render_form(page.handle, page.code, page.established_at, remaining)
        # Remove the launcher before returning the rendered page to the browser.
        page._drop_launcher()
        self._send(200, body)

    def do_POST(self) -> None:  # noqa: N802
        if not self._gate():
            return
        page = self.owner
        if not page._same_origin_post(self.headers.get("Origin"),
                                      self.headers.get("Sec-Fetch-Site")):
            self._send(403)
            return
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if ctype != "application/x-www-form-urlencoded" or not 0 < length <= _MAX_BODY:
            self._send(400)
            return
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        answer = (form.get("answer") or [""])[0]
        shown = (form.get("code") or [""])[0]
        if answer not in (ANSWER_MATCH, ANSWER_MISMATCH):
            self._send(400)
            return
        lang = "en" if (form.get("lang") or [""])[0] == "en" else "ru"
        kind = page._take_answer(answer, shown)
        self._send(410 if kind == "gone" else 200, self._result(kind, lang))
        if kind != "gone":
            page.close()

    def do_HEAD(self) -> None:  # noqa: N802
        self._send(405)

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD  # noqa: N815
