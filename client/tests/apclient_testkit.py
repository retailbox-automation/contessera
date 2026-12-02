"""Test toolkit for the client zone (mcp/cli/inbox): a FakeTransport that follows the §6
interface, and a builder for a client with a paired peer. Contains NO tests.

FakeTransport implements the same TransportLike contract as transport/api.py (§6 formats)
and is meant for unit tests.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field

from agentpost_client.crypto import Identity, PrekeyStore, build_plaintext, seal_envelope
from agentpost_client.crypto.keys import b64e, sign_prekey
from agentpost_client.inbox import AgentPostClient, ContactsStore, TransportError

OUR_HANDLE = "our-agent"
PEER_HANDLE = "peer-agent"
SERVER_URL = "https://agentpost.test"


@dataclass
class FakeTransport:
    """In-memory server for a single calling agent (body shapes as in §6.1–§6.9)."""

    our_handle: str = OUR_HANDLE
    mailbox: list[dict] = field(default_factory=list)
    sent: list[dict] = field(default_factory=list)
    bundles: dict[str, dict] = field(default_factory=dict)
    invites: dict[str, dict] = field(default_factory=dict)
    registered: list[dict] = field(default_factory=list)
    uploaded_prekeys: list[dict] = field(default_factory=list)
    acked_ids: list[str] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    #: 0.1.11 (§14.5): invite_proof of every accept (None means a classic link)
    accept_proofs: list = field(default_factory=list)
    #: §6.14 (0.1.4): the GET /v1/network answer. The default is one pair that already has
    #: some message history, so the counters in tests differ from each other and from zero.
    network_payload: dict = field(default_factory=lambda: {
        "self": {"handle": OUR_HANDLE, "registered_at": "2026-08-31T00:00:00Z"},
        "contacts": [{
            "handle": PEER_HANDLE,
            "established_at": "2026-08-31T00:00:00Z",
            "last_activity_at": "2026-09-08T12:00:00Z",
            "messages_sent": 2,
            "messages_received": 1,
            "last_message_at": "2026-09-08T12:00:00Z",
        }],
    })

    # --- §6.1 ---
    def register(self, handle: str, ed25519_pk: str, x25519_pk: str) -> dict:
        self.registered.append({"handle": handle, "ed25519_pk": ed25519_pk, "x25519_pk": x25519_pk})
        return {"handle": handle, "agent_id": "00000000-0000-4000-8000-000000000001",
                "created_at": "2026-08-31T09:00:00Z"}

    # --- §6.2 / §6.3 ---
    def upload_prekeys(self, prekeys: list[dict]) -> dict:
        self.uploaded_prekeys.extend(prekeys)
        return {"accepted": len(prekeys), "total_unused": len(self.uploaded_prekeys)}

    def prekeys_count(self) -> dict:
        return {"unused": len(self.uploaded_prekeys)}

    # --- §6.4 / §6.5 ---
    def create_invite(self) -> dict:
        token = base64.urlsafe_b64encode(b"\x01" * 32).decode().rstrip("=")
        return {"invite_url": f"{SERVER_URL}/i/{token}", "token": token,
                "expires_at": "2026-09-03T09:00:00Z"}

    def accept_invite(self, token: str, invite_proof: str | None = None) -> dict:
        if token not in self.invites:
            raise TransportError("invite_not_found", 404, "unknown invite token")
        self.accept_proofs.append(invite_proof)
        return self.invites[token]

    # --- §6.8 ---
    def get_bundle(self, handle: str) -> dict:
        if handle not in self.bundles:
            raise TransportError("not_paired", 403, "not paired")
        return self.bundles[handle]

    # --- §6.6 ---
    def send_envelope(self, envelope: dict) -> dict:
        self.sent.append(envelope)
        return {"msg_id": envelope["msg_id"], "accepted_at": "2026-08-31T09:05:00Z"}

    # --- §6.7 / §15.2 ---
    def get_messages(self, limit: int = 50, offset: int = 0) -> dict:
        page = self.mailbox[offset:offset + min(limit, 200)]
        return {"messages": page, "count": len(page), "limit": limit, "offset": offset}

    # --- §6.14 (0.1.4) ---
    def network(self) -> dict:
        return self.network_payload

    # --- §6.12 (0.1.3) ---
    def reject(self, msg_id: str, reason: str) -> dict:
        hit = [m for m in self.mailbox if m.get("msg_id") == msg_id]
        for m in hit:
            self.mailbox.remove(m)
        self.rejected.append({"msg_id": msg_id, "reason": reason})
        return {"msg_id": msg_id, "reason": reason,
                "status": "rejected" if hit else "already_gone"}

    # --- §6.9 / §15.3 ---
    def ack(self, msg_ids: list[str]) -> dict:
        acked, already = [], []
        for mid in msg_ids:
            hit = [m for m in self.mailbox if m.get("msg_id") == mid]
            if hit:
                for m in hit:
                    self.mailbox.remove(m)
                acked.append(mid)
            else:
                already.append(mid)
        self.acked_ids.extend(acked)
        return {"acked": acked, "already_acked": already}


def make_paired_client(tmp_path, *, n_prekeys: int = 5, verified: bool = True):
    """A client with an identity, local prekeys and a pinned (TOFU) peer, plus a FakeTransport.

    `verified=True` (the default since 0.1.3) means the owner has compared the safety number, as
    in a normally completed onboarding. Since 0.1.3 sending to an UNverified contact is
    rejected (`E_UNVERIFIED_RECIPIENT`), so receive tests that need an unverified sender
    ask for `verified=False` explicitly.

    Returns (client, transport, peer_identity).
    """
    home = tmp_path / "aphome"
    home.mkdir()
    ours = Identity.generate(OUR_HANDLE, SERVER_URL, created_at="2026-08-31T00:00:00Z")
    ours.save(str(home / "identity.json"))
    store = PrekeyStore()
    store.allocate(n_prekeys)
    store.save(str(home / "prekeys.json"))
    peer = Identity.generate(PEER_HANDLE, SERVER_URL, created_at="2026-08-31T00:00:00Z")
    contacts = ContactsStore()
    c = contacts.pin(PEER_HANDLE, peer.sign_pk, peer.dh_pk,
                     established_at="2026-08-31T00:00:00Z")
    if verified:
        c.verified = True
        c.verified_method = "cli"
        c.verified_at = "2026-08-31T00:05:00Z"
    contacts.save(str(home / "contacts.json"))

    transport = FakeTransport(our_handle=OUR_HANDLE)
    transport.bundles[PEER_HANDLE] = peer_bundle(peer)
    client = AgentPostClient(home=str(home), transport=transport)
    return client, transport, peer


def peer_bundle(peer: Identity, prekey: tuple[int, bytes, bytes] | None = None) -> dict:
    """The peer's §6.8 bundle; prekey = (prekey_id, sk, pk); sk is not sent, the test needs it to sign."""
    bundle: dict = {"ed25519_pk": b64e(peer.sign_pk), "x25519_pk": b64e(peer.dh_pk), "prekey": None}
    if prekey is not None:
        pid, _sk, pk = prekey
        bundle["prekey"] = {
            "prekey_id": pid,
            "x25519_pk": b64e(pk),
            "sig": b64e(sign_prekey(peer.sign_seed, pid, pk)),
        }
    return bundle


def envelope_from_peer(peer: Identity, client: AgentPostClient, data, note: str | None = None,
                       *, use_prekey: bool = True, schema: str = "test.v1",
                       sender_handle: str | None = None, to: str | None = None) -> dict:
    """The peer encrypts an envelope TO US: it takes our dh_pk and (optionally) the client's first local prekey."""
    ident = client.identity
    assert ident is not None
    recipient_prekey = None
    if use_prekey:
        p = client.prekeys.prekeys[0]
        recipient_prekey = (p.prekey_id, p.pk)
    plaintext = build_plaintext("application/json", schema, data, note)
    return seal_envelope(
        sender_sign_seed=peer.sign_seed,
        sender_handle=sender_handle or peer.handle,
        recipient_handle=to or ident.handle,
        recipient_dh_pk=ident.dh_pk,
        recipient_prekey=recipient_prekey,
        plaintext_obj=plaintext,
    )
