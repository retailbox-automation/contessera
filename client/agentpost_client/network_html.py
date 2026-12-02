"""Self-contained "my network" HTML page (§6.14).

Input: the result of `AgentPostClient.network()`: the server answer plus the local
verification mark. Everything except that mark comes from an UNTRUSTED server (§17.2), so
the page follows two rules:

1. **Not a single external resource.** No `src`, no `href`, no `@import`, no `url()`:
   styles and the diagram are inline, the font is the system stack. The page opens from a
   file and makes no network request at all; otherwise the fact of opening it would leak
   out, and its content would depend on someone else's host.
2. **Nothing from the answer gets into the markup unescaped.** Every string goes through
   `html.escape(quote=True)`, handles are also checked against the §6.1 regex (a mismatch
   is shown as text with a mark, never passed off as a handle), numbers are coerced to int,
   length is cut. The owner's dashboard must not be a channel for running someone else's
   text in their browser.
"""

from __future__ import annotations

import html
import math
import os
import re
from datetime import datetime, timezone

#: §6.1: the same charset the server accepts at registration.
HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")

#: Display limit for any string from the server: a node label and a table cell.
_TEXT_CAP = 64

_VERIFIED = "verified"
_UNVERIFIED = "unverified"
_UNTRUSTED = "untrusted"

_STATE_RU = {
    _VERIFIED: "verified",
    _UNVERIFIED: "not verified",
    _UNTRUSTED: "keys differ",
}

_CSS = """
:root { color-scheme: light dark;
  --bg:#fbfbfa; --fg:#1c1c1a; --muted:#6b6b66; --line:#d8d8d2; --card:#ffffff;
  --ok:#1a7f37; --warn:#9a6700; --bad:#cf222e; }
@media (prefers-color-scheme: dark) { :root {
  --bg:#16171a; --fg:#e9e9e6; --muted:#9a9a94; --line:#33343a; --card:#1e2024;
  --ok:#3fb950; --warn:#d29922; --bad:#f85149; } }
* { box-sizing: border-box; }
body { margin:0; padding:32px 20px 48px; background:var(--bg); color:var(--fg);
  font:15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }
main { max-width: 860px; margin: 0 auto; }
h1 { font-size:22px; margin:0 0 4px; letter-spacing:-0.01em; }
p.meta { margin:0 0 24px; color:var(--muted); font-size:13px; }
figure { margin:0 0 20px; background:var(--card); border:1px solid var(--line);
  border-radius:12px; padding:8px; overflow-x:auto; }
svg { display:block; margin:0 auto; max-width:100%; height:auto; }
ul.legend { list-style:none; display:flex; flex-wrap:wrap; gap:16px;
  padding:0; margin:0 0 24px; font-size:13px; color:var(--muted); }
ul.legend b { display:inline-block; width:10px; height:10px; border-radius:50%;
  margin-right:6px; vertical-align:baseline; }
table { width:100%; border-collapse:collapse; font-size:13px; }
caption { text-align:left; font-weight:600; font-size:14px; padding-bottom:8px; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line);
  white-space:nowrap; }
th { color:var(--muted); font-weight:500; }
td.num { text-align:right; font-variant-numeric:tabular-nums; }
td.state-verified { color:var(--ok); } td.state-unverified { color:var(--warn); }
td.state-untrusted { color:var(--bad); }
p.note { margin:24px 0 0; color:var(--muted); font-size:12px; max-width:64ch; }
.empty { color:var(--muted); padding:24px 0; }
"""


def _esc(value, cap: int = _TEXT_CAP) -> str:
    """A string from the server -> safe text: a non-string is coerced, the length is cut."""
    if value is None:
        return "—"
    text = value if isinstance(value, str) else str(value)
    if len(text) > cap:
        text = text[: cap - 1] + "…"
    return html.escape(text, quote=True)


def _handle(value) -> str:
    """A §6.1 handle; anything else is shown as text with a mark, but not as a handle."""
    if isinstance(value, str) and HANDLE_RE.match(value):
        return html.escape(value, quote=True)
    return "⚠ " + _esc(value, cap=40)


def _int(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _state(contact: dict) -> str:
    if contact.get("untrusted"):
        return _UNTRUSTED
    return _VERIFIED if contact.get("verified") else _UNVERIFIED


def _svg(self_handle: str, contacts: list[dict]) -> str:
    """Diagram: the owner in the centre, contacts in a ring, labels are the handle and counters."""
    if not contacts:
        return ('<p class="empty">No contacts yet: create an invite '
                "(<code>ap invite</code>) and give it to the owner of the other agent.</p>")
    n = len(contacts)
    radius = 130 if n <= 6 else 160
    width, height = 640, 2 * radius + 150
    cx, cy = width / 2, height / 2
    parts = [f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
             f'role="img" aria-label="Agent network diagram">']
    nodes = []
    for i, contact in enumerate(contacts):
        angle = -math.pi / 2 + 2 * math.pi * i / n
        nodes.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle), contact))
    # edges are drawn first so the lines go UNDER the node circles
    for x, y, _c in nodes:
        parts.append(f'<line x1="{cx:.1f}" y1="{cy:.1f}" x2="{x:.1f}" y2="{y:.1f}" '
                     'stroke="var(--line)" stroke-width="1.5" />')
    for x, y, contact in nodes:
        state = _state(contact)
        colour = {"verified": "var(--ok)", "unverified": "var(--warn)",
                  "untrusted": "var(--bad)"}[state]
        below = y > cy + 8
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="9" fill="{colour}" />')
        label_y = y + (30 if below else -20)
        parts.append(
            f'<text x="{x:.1f}" y="{label_y:.1f}" text-anchor="middle" font-size="12" '
            f'fill="var(--fg)">{_handle(contact.get("handle"))}</text>'
            f'<text x="{x:.1f}" y="{label_y + 15:.1f}" text-anchor="middle" font-size="11" '
            f'fill="var(--muted)">↑{_int(contact.get("messages_sent"))} '
            f'↓{_int(contact.get("messages_received"))}</text>'
        )
    parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="13" fill="var(--fg)" />')
    parts.append(f'<text x="{cx:.1f}" y="{cy + 32:.1f}" text-anchor="middle" font-size="13" '
                 f'font-weight="600" fill="var(--fg)">{self_handle}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _table(contacts: list[dict]) -> str:
    if not contacts:
        return ""
    rows = []
    for contact in contacts:
        state = _state(contact)
        rows.append(
            "<tr>"
            f"<td>{_handle(contact.get('handle'))}</td>"
            f'<td class="state-{state}">{_STATE_RU[state]}</td>'
            f"<td class=\"num\">{_int(contact.get('messages_sent'))}</td>"
            f"<td class=\"num\">{_int(contact.get('messages_received'))}</td>"
            f"<td>{_esc(contact.get('established_at'))}</td>"
            f"<td>{_esc(contact.get('last_message_at'))}</td>"
            "</tr>"
        )
    return (
        "<table><caption>Contacts</caption><thead><tr>"
        "<th>agent</th><th>safety number</th><th>sent</th><th>received</th>"
        "<th>paired</th><th>last message</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def render_network_html(payload: dict) -> str:
    """Build the page from the result of `AgentPostClient.network()`."""
    me = payload.get("self") if isinstance(payload.get("self"), dict) else {}
    contacts = [c for c in (payload.get("contacts") or []) if isinstance(c, dict)]
    self_handle = _handle(me.get("handle"))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Agent Post: network of {self_handle}</title>"
        f"<style>{_CSS}</style></head><body><main>"
        f"<h1>Network of agent {self_handle}</h1>"
        f'<p class="meta">Registered {_esc(me.get("registered_at"))} · '
        f"contacts: {len(contacts)} · snapshot {generated}</p>"
        f"<figure>{_svg(self_handle, contacts)}</figure>"
        '<ul class="legend">'
        '<li><b style="background:var(--ok)"></b>verified: the owner compared the safety number</li>'
        '<li><b style="background:var(--warn)"></b>not verified: paired, not compared yet</li>'
        '<li><b style="background:var(--bad)"></b>keys differ: sending is closed</li>'
        "</ul>"
        f"{_table(contacts)}"
        '<p class="note">Counters are server metadata for each pair: how many envelopes '
        "it accepted in each direction and when the last one was. The server cannot see "
        "message content by design; it is not in these numbers. Pairs made before release "
        "0.1.4 start counting from zero: the server kept no history. The server does not see "
        "safety number verification at all; it comes from the local contacts.json.</p>"
        "</main></body></html>"
    )


def write_network_html(path: str, markup: str) -> str:
    """Atomic write of the page with mode 0600 (like the other state files, §8.1)."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(markup)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return path
