"""Agent Post client CLI (§8.2): register / invite / accept / send / send-mandate /
inbox / show / reject / contacts / status / verify / repair / rotate-prekeys.

The same operations as the MCP tools, for cron and debugging, plus owner actions the model
does not have by design: `verify --confirm` (confirming the safety number comparison),
`reject` (§6.12) and `show` (§12.1: the copy of an incoming message saved before ack; the
client writes one for every message). By default `show` prints the copy in the same wrapper
and through the same sanitizer as `inbox`: a model with a shell can run it itself.
Raw bytes only with `show --raw`, and never to a terminal (control characters of someone
else's text).

`--json` is a ROOT parser flag: the working form is `ap --json inbox`, NOT
`ap inbox --json` (argparse accepts root flags only before the subcommand).

The recommended polling schedule puts decrypted messages INTO A FILE, not into the log:
`*/5 * * * * ap --json inbox --spool --quiet >> ~/agentpost-inbox.log 2>&1`
(otherwise plaintext would land in a log file with umask permissions).

Never prints keys or envelopes: only operation results (msg_id, handles, codes).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from typing import Any, Callable

from .errors import TransportErrorBase
from .inbox import REJECT_REASONS, AgentPostClient, ClientError, data_json_bytes
from .crypto.errors import ProtocolError, StorageError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ap", description="Agent Post client (§8.2)")
    parser.add_argument("--home", help="state directory (default $AGENTPOST_HOME or ~/.agentpost)")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print the result as JSON (for cron/agents)")
    parser.add_argument("--debug", action="store_true",
                        help="show the full traceback on error (by default one line is "
                             "printed). Like --json, this is a ROOT parser flag: "
                             "`ap --debug register …`")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("register", help="generate keys, register, upload prekeys")
    p.add_argument("handle", nargs="?", help="agent handle (required on first registration)")
    p.add_argument("--server", dest="server_url", help="server_url (required on first registration)")

    for operation in ("export-identity", "import-identity"):
        backup = sub.add_parser(operation, help="transfer the identity offline in an encrypted file; "
                                                "after importing, stop the agent on the source copy "
                                                "to avoid prekey conflicts")
        backup.add_argument("backup_file", metavar="FILE")
        if operation == "export-identity":
            backup.add_argument(
                "--backup-only", action="store_true",
                help="create a backup without marking this identity for transfer "
                     "in transfer.json; without this flag, the source warns on each "
                     "start; delete transfer.json to clear an existing transfer marker")

    p = sub.add_parser("invite", help="create an invite (TTL 72 h): an AP1 string to forward "
                                      "to the other person (no digits) or --link")
    p.add_argument("--name", help="what you call the invited person (\"Ivan Petrov\"): you will "
                                  "see this name on the \"Is this Ivan?\" page when they connect")
    p.add_argument("--link", action="store_true",
                   help="classic /i/{token} link, for someone on a client older than "
                        "0.1.11; confirmation is then by comparing 30 digits")

    p = sub.add_parser("accept", help="accept an invite: an AP1-... string or a link "
                                      "(registers if needed)")
    p.add_argument("url", help="an AP1-... string (the whole forwarded message is fine), a link "
                               "https://{domain}/i/{token} or a bare token")
    p.add_argument("--handle", help="handle for auto-registration if not registered yet")
    p.add_argument("--server", dest="server_url", help="server_url for auto-registration")

    p = sub.add_parser("send", help="send an E2E message to a contact (or a list)")
    p.add_argument("to", help="recipient handle; several separated by commas (fan-out)")
    p.add_argument("--data", required=True, help="JSON string of the content (the data field)")
    p.add_argument("--schema", default="message.v1", help="format tag of data (default message.v1)")
    p.add_argument("--note", help="optional comment")
    p.add_argument("--thread", dest="thread_id", help="thread_id to reply in an existing thread")
    p.add_argument("--allow-unverified", dest="allow_unverified", action="store_true",
                   help="send to a contact whose safety number the owner has not verified yet "
                        "(by default such a send is refused: E_UNVERIFIED_RECIPIENT)")

    p = sub.add_parser("send-mandate",
                       help="send a WORK ORDER in the published mandate.v1 form")
    p.add_argument("--to", required=True, help="contractor handle")
    p.add_argument("--story-url", dest="story_url", required=True,
                   help="link to the story card (https://...)")
    p.add_argument("--title", required=True, help="story title, verbatim")
    p.add_argument("--acceptance", action="append", required=True, metavar="CRITERION",
                   help="acceptance criterion verbatim from the card; repeatable (at least one)")
    p.add_argument("--frame", required=True,
                   help="context in words: project, epic, target branch, staging")
    p.add_argument("--due", help="due date, YYYY-MM-DD")
    p.add_argument("--story-ref", dest="story_ref",
                   help="the customer's story id, if it cannot be derived from the link")
    p.add_argument("--note", help="optional comment")
    p.add_argument("--allow-unverified", dest="allow_unverified", action="store_true",
                   help="send to an unconfirmed contractor (refused by default)")

    p = sub.add_parser("inbox", help="fetch and decrypt incoming messages (§8.3 wrapper)")
    ack_group = p.add_mutually_exclusive_group()
    ack_group.add_argument("--ack", dest="ack", action="store_true", default=True,
                           help="acknowledge processed messages (default)")
    ack_group.add_argument("--no-ack", dest="ack", action="store_false",
                           help="do not acknowledge (messages stay on the server). The private "
                                "prekey is retained until a confirmed ack, so a message "
                                "survives both a repeated poll and a crash")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--spool", action="store_true",
                   help="write decrypted messages to $AGENTPOST_HOME/inbox/<msg_id>.json (0600) "
                        "and print only msg_id/from/schema/size to stdout, for cron: "
                        "plaintext never gets into a log file with umask permissions. A copy "
                        "as received (before escaping) is always written before ack, even "
                        "without --spool: "
                        "$AGENTPOST_HOME/inbox/full/<msg_id>.json")
    p.add_argument("--quiet", action="store_true",
                   help="print only the summary line (counters and timing); meaningful "
                        "together with --spool")

    p = sub.add_parser("show", help="print in full the saved copy of an incoming message "
                                    "(§12.1: the client saves each one before ack), in the "
                                    "untrusted-data wrapper")
    p.add_argument("msg_id", help="msg_id of a received message (the client keeps a copy of each)")
    p.add_argument("--raw", action="store_true",
                   help="owner only: data as is, byte for byte (sha256 check, saving to "
                        "a file); only to a file or a pipe, never printed to a terminal")

    p = sub.add_parser("reject", help="remove from the server an envelope that cannot be processed "
                                      "and notify the sender with a reason code (§6.12)")
    p.add_argument("--msg-id", dest="msg_id", required=True)
    p.add_argument("--reason", required=True, choices=list(REJECT_REASONS),
                   help="a code from a closed set; nothing from the content is sent")

    sub.add_parser("contacts", help="local contact list")
    p = sub.add_parser("contact-name", help="set or clear a contact’s local name")
    p.add_argument("handle")
    name = p.add_mutually_exclusive_group(required=True)
    name.add_argument("name", nargs="?")
    name.add_argument("--clear", action="store_true")
    sub.add_parser("status", help="handle, server, contacts, prekeys, pending messages")

    p = sub.add_parser("network", help="your own network: who you are paired with, how many "
                                       "messages each way (§6.14)")
    p.add_argument("--html", dest="html_path", metavar="PATH",
                   help="also save a self-contained HTML page at this path "
                        "(network diagram, file 0600, opens without internet)")

    p = sub.add_parser("verify", help="show a contact's safety number; --confirm marks it verified")
    p.add_argument("handle")
    p.add_argument("--confirm", action="store_true",
                   help="mark the contact verified AFTER comparing the code over an outside "
                        "channel. This is an owner action: the MCP tool has no such parameter "
                        "(the model cannot vouch for itself)")
    p.add_argument("--page", action="store_true",
                   help="open a one-time confirmation page in the owner's browser and wait up "
                        "to 10 minutes for the answer: buttons \"Code matches\" / \"Does not "
                        "match\", or, for a contact who came through your AP1 string, \"Is this "
                        "Ivan?\" without digits. An agent on the CLI should run it in the "
                        "background or with a timeout of at least 11 minutes: an interrupted "
                        "command closes the page. The page address is not printed")

    p = sub.add_parser("repair", help="apply a postponed re-pin of a contact (contact.paired "
                                      "with new keys) after comparing the new safety number")
    p.add_argument("handle")
    p.add_argument("--confirm", action="store_true", help="replace the pin (after comparing the code)")

    p = sub.add_parser("rotate-prekeys", help="force a refill of the prekey pool (batch of 50)")

    return parser


def _spool_summary(result: dict, elapsed_ms: int) -> dict:
    """Poll summary WITHOUT content: counters, timing and one line of metadata per spooled
    message (msg_id / from / schema / size / path)."""
    return {
        "spooled": result.get("spooled", []),
        "counts": {
            "spooled": len(result.get("spooled", [])),
            "messages": len(result.get("messages", [])),
            "system": len(result.get("system", [])),
            "rejected": len(result.get("rejected", [])),
            "rejected_on_server": len(result.get("rejected_on_server", [])),
            # the envelope stayed on the server because the sender's fault is not proven:
            # cron must see this, otherwise the hold is invisible until warnings are read
            "held": len(result.get("held", [])),
            "acked": len(result.get("acked", [])),
        },
        "warnings": result.get("warnings", []),
        "elapsed_ms": elapsed_ms,
    }


def _human(result: Any, command: str, out) -> None:
    """Short human-readable output; the full one is via --json."""
    if command == "inbox":
        for sp in result.get("spooled", []):
            # NOT A SINGLE content field: only metadata and the path to the 0600 file
            print(f"[spooled] msg_id={sp.get('msg_id')} from={sp.get('from')} "
                  f"schema={sp.get('schema')} bytes={sp.get('bytes')} path={sp.get('path')}",
                  file=out)
        for w in result.get("warnings", []):
            print(f"⚠ {w}", file=out)
        for s in result.get("system", []):
            print(f"[system] {s.get('sys_type')}: {json.dumps(s.get('data'), ensure_ascii=False)}",
                  file=out)
            if s.get("safety_number"):
                print(f"  safety number: {s['safety_number']}", file=out)
        for m in result.get("messages", []):
            print(m["marker_begin"], file=out)
            print(f"from: {m['from']} ({'verified' if m['from_verified'] else 'unverified'})",
                  file=out)
            print(f"schema: {m.get('schema')}", file=out)
            card = m.get("data_summary") if m.get("data_summarized") else None
            if isinstance(card, dict):
                # §12.1: the body is not printed, only the card. The raw-read command is not
                # named here: this output is also read by a model that ran `ap inbox` from a shell
                label = f" label={card['label']}" if card.get("label") else ""
                print(f"data: [summarized: {card.get('size_bytes')} bytes > "
                      f"{card.get('display_max_bytes')}, sha256={card.get('sha256')}{label}]",
                      file=out)
            else:
                print(f"data: {json.dumps(m.get('data'), ensure_ascii=False)}", file=out)
            if m.get("note") is not None:
                print(f"note: {m['note']}", file=out)
            # the copy path is not printed: the copy is stored before the sanitizer, and this
            # output is also read by a model with a shell (§12.1 item 4)
            if m.get("stored_in_full"):
                print("[stored in full; read in full only on the owner's command]", file=out)
            elif m.get("type") == "untrusted_agent_message":
                print(f"[kept locally before the ack; show again: ap show {m.get('msg_id')}]",
                      file=out)
            print(m["marker_end"], file=out)
        for r in result.get("rejected", []):
            print(f"[rejected] msg_id={r.get('msg_id')} code={r.get('code')}", file=out)
        for r in result.get("rejected_on_server", []):
            print(f"[reject sent] msg_id={r.get('msg_id')} reason={r.get('reason')} "
                  f"status={r.get('status')}", file=out)
        for r in result.get("held", []):
            print(f"[held on server] msg_id={r.get('msg_id')} from={r.get('from')} "
                  f"code={r.get('code')} reason={r.get('reason')}", file=out)
        for r in result.get("notices", []):
            print(f"[notice] ref={r.get('ref_msg_id')} to={r.get('to')} status={r.get('status')}"
                  f"{' reason=' + str(r['reason']) if r.get('reason') else ''}", file=out)
        n = len(result.get("messages", [])) + len(result.get("spooled", []))
        print(f"-- {n} message(s), {len(result.get('rejected', []))} rejected, "
              f"{len(result.get('acked', []))} acked", file=out)
        return
    if command == "show":
        if result.get("type") == "raw_stored_data":
            # `--raw`: data as is, with the same serialization that computes the card's
            # threshold and sha256: `ap show --raw <id> | shasum -a 256` matches the card
            _write_exact(out, result["raw"].encode("utf-8"))
            return
        # by default, like `inbox`: markers, sanitized data, sanitized note
        print(result["marker_begin"], file=out)
        print(f"from: {result['from']} "
              f"({'verified' if result['from_verified'] else 'unverified'})", file=out)
        print(f"schema: {result.get('schema')}  msg_id: {result.get('msg_id')}  "
              f"size: {result.get('size_bytes')} bytes  sha256: {result.get('sha256')}"
              f"{'  (sanitized for display)' if result.get('data_sanitized') else ''}", file=out)
        print(f"data: {json.dumps(result.get('data'), ensure_ascii=False)}", file=out)
        if result.get("note") is not None:
            print(f"note: {result['note']}", file=out)
        print(result["marker_end"], file=out)
        return
    if command == "contacts":
        for c in result.get("contacts", []):
            flags = []
            if c["verified"]:
                flags.append("verified")
            if c["untrusted"]:
                flags.append("UNTRUSTED")
            label = f"{c['display_name']} [{c['handle']}]" if c.get("display_name") else c["handle"]
            print(f"{label}  {'(' + ', '.join(flags) + ')' if flags else '(unverified)'}", file=out)
        if not result.get("contacts"):
            print("(no contacts)", file=out)
        return
    if command == "network":
        me = result.get("self") or {}
        print(f"{me.get('handle', '?')} — {len(result.get('contacts', []))} contact(s), "
              f"registered {me.get('registered_at', '?')}", file=out)
        print(f"{'agent':<34}{'state':<12}{'sent':>6}{'received':>10}  last message", file=out)
        for c in result.get("contacts", []):
            state = "UNTRUSTED" if c.get("untrusted") else (
                "verified" if c.get("verified") else "unverified")
            print(f"{str(c.get('handle', '?')):<34}{state:<12}"
                  f"{c.get('messages_sent', 0):>6}{c.get('messages_received', 0):>10}  "
                  f"{c.get('last_message_at') or '—'}", file=out)
        if not result.get("contacts"):
            print("(no contacts yet — `ap invite` creates a link to share)", file=out)
        if result.get("html_path"):
            print(f"HTML: {result['html_path']}", file=out)
        return
    print(json.dumps(result, ensure_ascii=False, indent=2), file=out)


def _error_payload(exc: BaseException, command: str) -> dict:
    """Machine-readable description of a failure: code, a short explanation and, for
    transient ones, a direct recommendation to repeat THE SAME command."""
    code = getattr(exc, "code", None) or getattr(exc, "error", None) or type(exc).__name__
    detail = getattr(exc, "message", "") or str(exc)
    payload: dict[str, Any] = {"error": code, "message": detail}
    if getattr(exc, "transient", False):
        payload["transient"] = True
        payload["detail"] = detail
        payload["message"] = f"the server did not respond — retry `ap {command}`"
    return payload


def _print_error(exc: BaseException, args: argparse.Namespace) -> None:
    """Print a failure to stderr in BOTH modes, and the traceback only under --debug.

    Why stderr even with `--json`: stdout is the RESULT channel, and a cron consumer reads
    it as a result. An `{"error": ...}` printed there parses as valid JSON, and a line like
    `json.load(...).get("pending_messages", 0)` turns "server unavailable" into "zero
    messages": a lost connection becomes invisible exactly where it must be noticed. An
    error on stderr leaves stdout empty: the consumer sees the failure, and the error text
    lands in its log.
    """
    payload = _error_payload(exc, args.command)
    if args.debug:
        traceback.print_exception(exc, file=sys.stderr)
    if args.as_json:
        print(json.dumps(payload, ensure_ascii=False), file=sys.stderr)
    else:
        print(f"error: {payload['error']}: {payload['message']}", file=sys.stderr)
        if payload.get("transient"):
            print(f"  ({payload['detail']}; run `ap --debug {args.command} …` "
                  "for the full traceback)", file=sys.stderr)


def main(argv: list[str] | None = None,
         client_factory: Callable[..., AgentPostClient] | None = None,
         out=None) -> int:
    out = out if out is not None else sys.stdout
    args = _build_parser().parse_args(argv)
    factory = client_factory or AgentPostClient
    if args.command == "show" and args.raw and _is_tty(out):
        # raw bytes of someone else's message are not printed to a terminal: C1 (0x9B, CSI)
        # and bidi control the owner's terminal. To a file or a pipe is fine.
        print(f"error: raw_to_terminal: `ap show --raw` prints the sender's bytes unchanged and "
              f"is not printed to a terminal — redirect it: ap show --raw {args.msg_id} > "
              f"data.json (or drop --raw for the wrapped, sanitized view)", file=sys.stderr)
        return 1
    started = time.monotonic()
    try:
        if args.command in {"export-identity", "import-identity"}:
            result = _identity_backup(args)
        else:
            client = factory(home=args.home) if args.home else factory()
            result = _dispatch(client, args)
    except (ClientError, TransportErrorBase, ProtocolError, StorageError, ValueError) as exc:
        # TransportErrorBase is the COMMON base of both trees (errors.py). Catching only the
        # API-level exception let a plain connection drop escape as a long traceback.
        _print_error(exc, args)
        return 1
    elapsed_ms = int((time.monotonic() - started) * 1000)
    printable = result
    if getattr(args, "quiet", False):
        # --quiet: only counters, timing and spool metadata go out; content is printed
        # neither in JSON nor in human mode
        printable = _spool_summary(result, elapsed_ms) if isinstance(result, dict) else result
    if args.command == "show" and args.raw:
        _human(result, args.command, out)  # raw bytes even with --json: a wrapper would change them
    elif args.as_json:
        print(json.dumps(printable, ensure_ascii=False), file=out)
    elif getattr(args, "quiet", False):
        counts = printable.get("counts", {}) if isinstance(printable, dict) else {}
        for sp in printable.get("spooled", []) if isinstance(printable, dict) else []:
            print(f"[spooled] msg_id={sp.get('msg_id')} from={sp.get('from')} "
                  f"bytes={sp.get('bytes')} path={sp.get('path')}", file=out)
        print(f"-- spooled={counts.get('spooled', 0)} rejected={counts.get('rejected', 0)} "
              f"acked={counts.get('acked', 0)} in {elapsed_ms}ms", file=out)
    else:
        _human(result, args.command, out)
    if args.command in ("send", "send-mandate") and isinstance(result, dict) \
            and result.get("warning"):
        # §12.1: the size warning is diagnostics, not a result: stderr in both modes
        print(f"warning: {result['warning']}", file=sys.stderr)
    # An operation can fail WITHOUT an exception: the exit code must show it, otherwise
    # cron or a script will consider the work order sent.
    reasons = _failure_reasons(result)
    if reasons:
        if not args.as_json:  # in --json mode the reason is already in the printed JSON
            for line in reasons:
                print(f"error: {line}", file=sys.stderr)
        return 1
    return 0


def _identity_backup(args: argparse.Namespace) -> dict:
    import getpass
    import os
    import warnings
    from pathlib import Path

    from .identity_backup import export_identity, import_identity

    home = Path(args.home or os.environ.get("AGENTPOST_HOME") or "~/.agentpost").expanduser()
    backup = Path(args.backup_file).expanduser()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            phrase = getpass.getpass("Backup passphrase: ")
            if args.command == "export-identity":
                if phrase != getpass.getpass("Repeat the passphrase: "):
                    raise StorageError("backup passphrases do not match")
                outcome = export_identity(home, backup, phrase, backup_only=args.backup_only)
            else:
                outcome = import_identity(backup, home, phrase)
    except (getpass.GetPassWarning, EOFError):
        raise StorageError("identity backup requires a terminal with hidden input") from None
    return {"status": "exported" if args.command == "export-identity" else "imported", **outcome}


def _verify_by_page(client: AgentPostClient, handle: str) -> dict:
    """`ap verify <handle> --page`: open the page and wait for the owner's answer.

    The process lives while the page is open (the listener is a thread of this process).
    The page address is not printed: an agent with a shell may read the CLI output."""
    result = client.verify_contact(handle)
    if result.get("verified"):
        result["confirm_page"] = "not_needed"
        return result
    page = client.open_confirm_page(handle)
    result.update(page)
    if page.get("reason") == "untrusted":
        result["error"] = "contact_untrusted"
        result["message"] = (f"{handle} is untrusted (IDENTITY_KEY_MISMATCH): do not confirm; "
                             "re-pair with a new invite over a trusted channel")
        return result
    if page.get("confirm_page") == "declined":
        result["error"] = "declined"
        result["message"] = (f"the owner already answered 'No, I don't know them' for {handle}; "
                             "invite again, or confirm in the terminal: ap verify "
                             f"{handle} --confirm")
        return result
    if page.get("confirm_page") == "unavailable":
        result["error"] = "confirm_page_unavailable"
        result["message"] = (f"could not open the confirmation page ({page.get('reason')}); "
                             f"compare the code and run: ap verify {handle} --confirm")
        return result
    if page.get("confirm_page") == "opened":
        live = client._confirm_pages.get(handle)
        if live is not None:
            live.wait()
        result["page_answer"] = client.page_answer(handle)
        contact = client.contacts.get(handle)
        if contact is not None:
            result.update({"verified": contact.verified,
                           "verified_method": contact.verified_method,
                           "verified_at": contact.verified_at})
        if not result.get("verified"):
            result["error"] = "not_confirmed"
            result["message"] = f"the owner did not confirm on the page: {result['page_answer']}"
    return result


def _is_tty(out) -> bool:
    try:
        return bool(out.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _write_exact(out, raw: bytes) -> None:
    """Exactly these bytes, with no trailing newline (`ap show --raw`).

    Output through print would add a trailing `\\n`, and the sha256 of the output would not
    match the card's sha256. Bytes go to the stream's binary buffer when there is one: the
    stdout encoding (not UTF-8 in some locales and consoles) and line-ending translation
    do not change them."""
    buffer = getattr(out, "buffer", None)
    if buffer is not None:
        out.flush()
        buffer.write(raw)
        buffer.flush()
        return
    out.write(raw.decode("utf-8"))  # text stream without a buffer (StringIO in tests)
    out.flush()


def _failure_reasons(result: Any) -> list[str]:
    """Operation failure reasons for which the exit code must be non-zero.

    A failure lives on TWO levels: the top one (`error`: the send_mandate form gate, an
    invalid due) and per recipient (`results[i].error`: the same gate on send,
    unknown_contact, IDENTITY_KEY_MISMATCH, a TransportError for a given recipient).
    Checking only the top level is not enough: `ap send` with broken data and
    `ap send-mandate` to an unpaired recipient would exit 0 with an empty transport.sent.

    A partial fan-out (one accepted, another did not) is also a failure: a script that
    judges by the exit code must not consider the work order delivered to everyone. An
    empty `results` means it went to nobody. Only `results` is checked: `rejected` in
    check_inbox is a normal receive outcome (§12), not an operation failure.
    """
    if not isinstance(result, dict):
        return []
    reasons: list[str] = []
    if result.get("error"):
        reasons.append(f"{result['error']}: {result.get('message', '')}".rstrip(": "))
    results = result.get("results")
    if isinstance(results, list):
        for r in results:
            if isinstance(r, dict) and r.get("error"):
                reasons.append(f"{r.get('to', '?')}: {r['error']}: "
                               f"{r.get('message', '')}".rstrip(": "))
        if not results:
            reasons.append("nothing was sent: no recipients")
    return reasons


def _dispatch(client: AgentPostClient, args: argparse.Namespace) -> dict:
    cmd = args.command
    if cmd == "register":
        return client.register(handle=args.handle, server_url=args.server_url)
    if cmd == "invite":
        return client.create_invite(name=args.name, classic=args.link)
    if cmd == "accept":
        return client.accept_invite(args.url, handle=args.handle, server_url=args.server_url)
    if cmd == "send":
        try:
            data = json.loads(args.data)
        except json.JSONDecodeError as exc:
            raise ClientError("invalid_data_json", str(exc)) from exc
        to: str | list[str] = args.to.split(",") if "," in args.to else args.to
        return client.send(to, data, schema=args.schema, note=args.note,
                           thread_id=args.thread_id, allow_unverified=args.allow_unverified)
    if cmd == "send-mandate":
        return client.send_mandate(args.to, story_url=args.story_url, title=args.title,
                                   acceptance=args.acceptance, frame=args.frame,
                                   due=args.due, story_ref=args.story_ref, note=args.note,
                                   allow_unverified=args.allow_unverified)
    if cmd == "inbox":
        return client.check_inbox(ack=args.ack, limit=args.limit, spool=args.spool)
    if cmd == "show":
        if args.raw:
            record = client.read_full_data(args.msg_id)
            return {"type": "raw_stored_data", "msg_id": args.msg_id,
                    "sha256": record.get("sha256"),
                    "raw": data_json_bytes(record.get("data")).decode("utf-8")}
        return client.show_full(args.msg_id)
    if cmd == "reject":
        return client.reject(args.msg_id, args.reason)
    if cmd == "contacts":
        return {"contacts": client.list_contacts()}
    if cmd == "contact-name":
        return client.set_contact_name(args.handle, "" if args.clear else args.name)
    if cmd == "status":
        return client.status()
    if cmd == "network":
        result = client.network()
        if args.html_path:
            from .network_html import render_network_html, write_network_html

            result["html_path"] = write_network_html(args.html_path,
                                                     render_network_html(result))
        return result
    if cmd == "verify":
        if args.page and not args.confirm:
            return _verify_by_page(client, args.handle)
        return client.verify_contact(args.handle, confirm=args.confirm)
    if cmd == "repair":
        return client.repair_contact(args.handle, confirm=args.confirm)
    if cmd == "rotate-prekeys":
        return client.rotate_prekeys()
    raise ClientError("unknown_command", cmd)  # pragma: no cover: argparse will not let it through


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
