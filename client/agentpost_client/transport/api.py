"""Typed wrappers of the server endpoints (protocol §6) on top of AgentPostHTTP.

A thin layer: knows the paths, body shapes and §6/§7 codes; does no cryptography
(envelopes are built by crypto.envelope, prekey signatures by crypto.keys).
"""

from __future__ import annotations

import base64
import re
from uuid import UUID
from urllib.parse import urlsplit

from nacl.signing import SigningKey

from ..crypto.signing import register_proof_input
from .http import AgentPostHTTP, EnvelopeTooLarge, serialize_body, ProtocolViolation

# §14.1: unpadded base64url of 32 bytes -> exactly 43 characters
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
# §6.1: handle format (validated before going to the network: path /v1/agents/{handle}/bundle)
_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")

ENVELOPE_MAX_BYTES = 8 * 1024 * 1024  # §4.2: a protocol constant


def invite_token_from(value: str) -> str:
    """Extracts the invite token from a link like https://{domain}/i/{token} or validates
    a bare token (§14.1). The accept_invite tool takes a URL (spec §8.1)."""
    candidate = value.strip()
    if "://" in candidate:
        path = urlsplit(candidate).path
        prefix = "/i/"
        if not path.startswith(prefix):
            raise ValueError(f"invite URL path must start with {prefix!r} (§14.1)")
        candidate = path[len(prefix):].rstrip("/")
    if not _TOKEN_RE.fullmatch(candidate):
        raise ValueError("invite token must match ^[A-Za-z0-9_-]{43}$ (§14.1)")
    return candidate


def _json(resp) -> dict:
    """Body of a successful answer. Not a JSON object (a proxy page with status 200): outcome unknown."""
    try:
        body = resp.json()
    except (ValueError, RecursionError):
        body = None
    if not isinstance(body, dict):
        raise ProtocolViolation(f"non-JSON body on HTTP {resp.status_code}", resp.status_code)
    return body



class AgentPostAPI:
    """§6 methods. All except register need credentials in the http client (§5)."""

    def __init__(self, http: AgentPostHTTP) -> None:
        self.http = http

    # --- §6.1 ---

    async def register(
        self, handle: str, ed25519_pk: str, x25519_pk: str, *, proof_seed: bytes | None = None
    ) -> dict:
        """Register under §6.1; providing proof_seed enables proof of possession."""
        path = "/v1/agents/register"
        body = {"handle": handle, "ed25519_pk": ed25519_pk, "x25519_pk": x25519_pk}
        if proof_seed is not None:
            ed_raw = base64.b64decode(ed25519_pk, validate=True)
            x_raw = base64.b64decode(x25519_pk, validate=True)
            payload = register_proof_input(handle, ed_raw, x_raw)
            body["proof"] = base64.b64encode(SigningKey(proof_seed).sign(payload).signature).decode("ascii")
            path += "/v2"
        resp = await self.http.request("POST", path, body=body, authenticated=False)
        data = _json(resp)
        data["created"] = resp.status_code == 201
        return data

    # --- §6.2 / §6.3 ---

    async def upload_prekeys(self, prekeys: list[dict]) -> dict:
        """POST /v1/prekeys: items {prekey_id, x25519_pk, sig} (crypto.Prekey.to_upload_obj).
        The request is atomic: either all are accepted or none (§6.2)."""
        resp = await self.http.request("POST", "/v1/prekeys", body={"prekeys": prekeys})
        return _json(resp)

    async def prekey_count(self) -> int:
        """GET /v1/prekeys/count -> the number of unused ones left (§6.3)."""
        resp = await self.http.request("GET", "/v1/prekeys/count")
        return _json(resp)["unused"]

    # --- §6.4 / §6.5 ---

    async def create_invite(self) -> dict:
        """POST /v1/invites -> {invite_url, token, expires_at} (§6.4; the body is the literal {})."""
        resp = await self.http.request("POST", "/v1/invites", body={})
        return _json(resp)

    async def accept_invite(self, token_or_url: str, invite_proof: str | None = None) -> dict:
        """POST /v1/invites/{token}/accept → {paired_with, bundle} (§6.5, §14.2).
        Takes both an /i/{token} link and a bare token. §14.5: `invite_proof` (base64, 32 B)
        goes in the body; the server passes it on to the inviter."""
        token = invite_token_from(token_or_url)
        body = {"invite_proof": invite_proof} if invite_proof else {}
        resp = await self.http.request("POST", f"/v1/invites/{token}/accept", body=body)
        return _json(resp)

    async def list_invites(self) -> dict:
        return _json(await self.http.request("GET", "/v1/invites"))

    async def revoke_invite(self, token_or_url: str) -> dict:
        token = invite_token_from(token_or_url)
        return _json(await self.http.request("DELETE", f"/v1/invites/{token}"))

    async def unpair(self, handle: str) -> dict:
        if not _HANDLE_RE.fullmatch(handle):
            raise ValueError("invalid contact handle")
        return _json(await self.http.request("DELETE", f"/v1/contacts/{handle}"))

    async def block_contact(self, handle: str) -> dict:
        if not _HANDLE_RE.fullmatch(handle):
            raise ValueError("invalid contact handle")
        return _json(await self.http.request("PUT", f"/v1/contacts/{handle}/block"))

    # --- §6.8 ---

    async def get_bundle(self, handle: str) -> dict:
        """GET /v1/agents/{handle}/bundle → {ed25519_pk, x25519_pk, prekey|null} (§6.8).
        The prekey is handed out atomically and "burns" with this call; null -> §6.8.1 fallback."""
        if not _HANDLE_RE.fullmatch(handle):
            raise ValueError("handle does not match ^[a-z0-9][a-z0-9-]{2,31}$ (§6.1)")
        resp = await self.http.request("GET", f"/v1/agents/{handle}/bundle")
        return _json(resp)

    # --- §6.6 / §6.7 / §6.9 ---

    async def send_message(self, envelope: dict) -> dict:
        """POST /v1/messages: the body is the whole envelope (§6.6). The 8 MiB limit is checked
        BEFORE the network request (§4.2, the client's duty)."""
        raw = serialize_body(envelope)
        if len(raw) > ENVELOPE_MAX_BYTES:
            raise EnvelopeTooLarge(
                f"serialized envelope is {len(raw)} bytes > {ENVELOPE_MAX_BYTES} (§4.2)"
            )
        resp = await self.http.request("POST", "/v1/messages", body=raw)
        return _json(resp)

    async def list_messages(self, limit: int | None = None, offset: int | None = None) -> dict:
        """GET /v1/messages → {messages, count, limit, offset} (§6.7, §15.2).
        The query is not part of the signed path (§5.2 item 3)."""
        params: dict[str, int] = {}
        if limit is not None:
            params["limit"] = limit
        if offset is not None:
            params["offset"] = offset
        resp = await self.http.request("GET", "/v1/messages", params=params or None)
        return _json(resp)

    async def message_status(self, msg_id: str) -> dict:
        """Get delivery metadata for your own message by UUID."""
        key = UUID(msg_id)
        return _json(await self.http.request("GET", f"/v1/messages/{key}/status"))

    async def ack(self, msg_ids: list[str]) -> dict:
        """POST /v1/messages/ack -> {acked, already_acked}; always 200, idempotent (§15.3)."""
        resp = await self.http.request("POST", "/v1/messages/ack", body={"msg_ids": list(msg_ids)})
        return _json(resp)

    # --- §6.14 (0.1.4) ---

    async def get_network(self) -> dict:
        """GET /v1/network -> {self, contacts} (§6.14). Only OWN pairs: the endpoint never
        returns other agents' links or third-party metadata, by design."""
        resp = await self.http.request("GET", "/v1/network")
        return _json(resp)

    # --- §6.12 (0.1.3) ---

    async def reject(self, msg_id: str, reason: str) -> dict:
        """POST /v1/messages/reject -> {msg_id, reason, status}; always 200, idempotent
        (§6.12/§15.5). Removes from the server an envelope the recipient will never process
        and puts `message_rejected` with the reason code into the sender's queue."""
        resp = await self.http.request(
            "POST", "/v1/messages/reject", body={"msg_id": msg_id, "reason": reason})
        return _json(resp)
