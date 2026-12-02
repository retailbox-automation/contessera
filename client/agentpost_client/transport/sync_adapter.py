"""Synchronous adapter AgentPostAPI -> TransportLike.

MCP tools and the CLI are synchronous, the transport is async: the adapter keeps its own
event loop and renames three methods to match the `inbox.TransportLike` contract
(prekeys_count/send_envelope/get_messages).
"""

import asyncio
import threading
from typing import Any

from .api import AgentPostAPI
from .http import AgentPostHTTP


class SyncTransport:
    """TransportLike on top of the async AgentPostAPI.

    The loop lives in a separate thread, so the adapter works both inside someone else's
    running loop (the MCP stdio server) and in plain synchronous code.
    """

    def __init__(self, http: AgentPostHTTP) -> None:
        self._http = http
        self._api = AgentPostAPI(http)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()

    @property
    def prekeys_remaining(self) -> int | None:
        """The last X-Prekeys-Remaining from an authenticated answer (§6); None if none yet."""
        return self._http.prekeys_remaining

    def _run(self, coro) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result()

    def close(self) -> None:
        try:
            self._run(self._http.aclose())
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=5)

    # --- TransportLike (§6) ---

    def register(self, handle: str, ed25519_pk: str, x25519_pk: str) -> dict:
        return self._run(self._api.register(handle, ed25519_pk, x25519_pk))

    def upload_prekeys(self, prekeys: list[dict]) -> dict:
        return self._run(self._api.upload_prekeys(prekeys))

    def prekeys_count(self) -> dict:
        return {"remaining": self._run(self._api.prekey_count())}

    def create_invite(self) -> dict:
        return self._run(self._api.create_invite())

    def accept_invite(self, token: str, invite_proof: str | None = None) -> dict:
        return self._run(self._api.accept_invite(token, invite_proof=invite_proof))

    def get_bundle(self, handle: str) -> dict:
        return self._run(self._api.get_bundle(handle))

    def send_envelope(self, envelope: dict) -> dict:
        return self._run(self._api.send_message(envelope))

    def get_messages(self, limit: int = 50, offset: int = 0) -> dict:
        return self._run(self._api.list_messages(limit=limit, offset=offset))

    def ack(self, msg_ids: list[str]) -> dict:
        return self._run(self._api.ack(msg_ids))

    def reject(self, msg_id: str, reason: str) -> dict:
        return self._run(self._api.reject(msg_id, reason))

    def network(self) -> dict:
        return self._run(self._api.get_network())


def build_sync_transport(identity, **http_kwargs) -> SyncTransport:
    """Builds the transport from an Identity (§8): server_url + handle + signing seed."""
    http = AgentPostHTTP(
        identity.server_url,
        handle=identity.handle,
        sign_seed=identity.sign_seed,
        **http_kwargs,
    )
    return SyncTransport(http)
