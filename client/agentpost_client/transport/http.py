"""Client HTTP layer: signs every request (§5), limits and errors (§4, §7).

Every authenticated request carries the four §5.1 headers; the signature is built per §5.2
over the RAW bytes of the body actually sent (serialization happens exactly once: the same
bytes go over the wire and into body_hash). The query string is NOT part of the signed path
(§5.2 item 3). §7 answers with HTTP status >= 400 are turned into exceptions by the
machine-readable `error` field (not by message).

Envelopes, keys and request bodies are NOT logged.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

import httpx

from ..crypto.signing import build_auth_headers
from ..errors import TransportErrorBase

# §6: the client MUST start a refill when X-Prekeys-Remaining < 10
PREKEY_LOW_WATERMARK = 10

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


# ---------------------------------------------------------------------------
# Exceptions (§7): the client decides ONLY by `error` and the HTTP status
# ---------------------------------------------------------------------------


class TransportError(TransportErrorBase):
    """Base of all errors of the client transport layer.

    Inherits `errors.TransportErrorBase`, so `cli.main` and MCP catch ONE base class that
    covers both §7 answers and dropped connections. The first string argument becomes
    `message`, so any handler has something to show the owner without inspecting the
    type.
    """

    def __init__(self, *args):
        super().__init__(*args)
        if args and isinstance(args[0], str):
            self.message = args[0]


class TransportFailure(TransportError):
    """Network error / timeout: there was no server answer (wraps httpx exceptions).

    `transient = True`: the server did not answer, so the operation may not have arrived at
    all; a retry makes sense, and the owner can be told "the server did not answer, try
    again" instead of a traceback. Which httpx error it was stays in `__cause__`: from it
    the caller tells "never left the client" from "the answer was lost".
    """

    transient = True


class ProtocolViolation(TransportError):
    """The server answer does not match the contract (for example, an error body not in §7).

    `status_code` is kept: a 5xx page from a proxy does NOT come in the §7 format, and
    without the status it could not be told from a real contract violation, while it is
    exactly the typical temporary failure worth retrying on an idempotent path.
    """

    error = "protocol_violation"

    def __init__(self, message: str = "", status_code: int = 0):
        super().__init__(message)
        self.status_code = status_code


class EnvelopeTooLarge(TransportError):
    """§4.2: the client MUST refuse to send an envelope > 8 MiB BEFORE the network request."""

    error = "envelope_too_large"


class ApiResponseError(TransportError):
    """An answer >= 400 in the §7 format. An unknown `error` code stays in this base class:
    an opaque generic error, its meaning is not guessed from the status (§7)."""

    def __init__(self, status_code: int, error: str, message: str = "",
                 details: dict | None = None, retry_after: int | None = None):
        # super() first: the base puts its string argument into `message`, and the server's
        # real message must overwrite it, not the other way round
        super().__init__(f"{status_code} {error}: {message}")
        self.status_code = status_code
        self.error = error
        self.message = message
        self.details = details if isinstance(details, dict) else {}
        self.retry_after = retry_after


class AuthenticationError(ApiResponseError):
    """§5.6: missing_auth_headers / agent_not_found / invalid_signature / clock_skew /
    replay_detected / malformed_nonce / malformed_timestamp."""


class RateLimitedError(ApiResponseError):
    """§4.3: 429 + Retry-After (delta-seconds) + details.limit/window_seconds/retry_after."""


class NotPairedError(ApiResponseError):
    """§6.6/§6.8: 403 not_paired (the same for a nonexistent and an unpaired recipient)."""


class HandleTakenError(ApiResponseError):
    """§6.1: 409 handle_taken; details.suggestions has at least three free alternatives."""

    @property
    def suggestions(self) -> list[str]:
        value = self.details.get("suggestions")
        return [s for s in value if isinstance(s, str)] if isinstance(value, list) else []


class InviteError(ApiResponseError):
    """§6.5/§14.1: invite_not_found / invite_expired_or_used / cannot_accept_own_invite."""


class ValidationError(ApiResponseError):
    """Other known §7 codes (400/409/413/415 class)."""


_AUTH_CODES = frozenset({
    "missing_auth_headers", "agent_not_found", "invalid_signature",
    "clock_skew", "replay_detected", "malformed_nonce", "malformed_timestamp",
})
_INVITE_CODES = frozenset({"invite_not_found", "invite_expired_or_used", "cannot_accept_own_invite"})
# Other codes of the §7 summary table are ValidationError; codes NOT listed anywhere get the base class
_VALIDATION_CODES = frozenset({
    "invalid_encoding", "missing_content_type", "malformed_json", "envelope_too_large",
    "request_too_large",
    "invalid_handle_format", "reserved_handle", "invalid_public_key",
    "duplicate_prekey_id", "too_many_prekeys", "invalid_prekey_signature",
    "prekey_quota_exceeded", "sender_mismatch", "malformed_envelope",
    "invalid_envelope_signature", "unsupported_version", "recipient_not_found",
    "duplicate_msg_id", "invalid_pagination", "insecure_webhook_url", "weak_webhook_secret",
})


def error_from_response(response: httpx.Response) -> ApiResponseError:
    """Turns a §7 body into an exception. A body that does not match §7 is ProtocolViolation."""
    try:
        payload = response.json()
    except ValueError:
        raise ProtocolViolation(
            f"non-JSON error body on HTTP {response.status_code}",
            status_code=response.status_code,
        ) from None
    if not isinstance(payload, dict) or not isinstance(payload.get("error"), str):
        raise ProtocolViolation(f"error body without 'error' field on HTTP {response.status_code}",
                                status_code=response.status_code)
    error = payload["error"]
    message = payload.get("message") if isinstance(payload.get("message"), str) else ""
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}

    retry_after: int | None = None
    header = response.headers.get("Retry-After")
    if header is not None and header.isdigit():  # §4.3: delta-seconds, not an HTTP-date
        retry_after = int(header)
    elif isinstance(details.get("retry_after"), int):
        retry_after = details["retry_after"]

    args = (response.status_code, error, message, details, retry_after)
    if error == "rate_limited":
        return RateLimitedError(*args)
    if error in _AUTH_CODES:
        return AuthenticationError(*args)
    if error == "not_paired":
        return NotPairedError(*args)
    if error == "handle_taken":
        return HandleTakenError(*args)
    if error in _INVITE_CODES:
        return InviteError(*args)
    if error in _VALIDATION_CODES:
        return ValidationError(*args)
    return ApiResponseError(*args)  # §7: an unknown code is an opaque generic error


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def serialize_body(body: dict | list) -> bytes:
    """The single serialization of the body: these same bytes go over the wire and into body_hash (§5.2)."""
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class AgentPostHTTP:
    """Async httpx client that signs every authenticated request per §5.

    - `server_url`: the only configuration point (§4.1); http:// is allowed only for
      localhost or with an explicit `allow_http=True` (local integration tests);
    - `on_low_prekeys(remaining)`: async auto-refill callback, run as a task (without
      blocking the current answer, §6) when X-Prekeys-Remaining < low_watermark; a second
      start while a refill is already running is suppressed.
    """

    def __init__(
        self,
        server_url: str,
        *,
        handle: str | None = None,
        sign_seed: bytes | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
        clock: Callable[[], float] = time.time,
        on_low_prekeys: Callable[[int], Awaitable[None]] | None = None,
        low_watermark: int = PREKEY_LOW_WATERMARK,
        allow_http: bool = False,
        auth_version: int = 1,
    ) -> None:
        if auth_version not in (1, 2):
            raise ValueError("auth_version must be 1 or 2")
        self._auth_version = auth_version
        parts = urlsplit(server_url)
        if parts.scheme == "http":
            if not allow_http and parts.hostname not in _LOCAL_HOSTS:
                # §4.1: the client MUST NOT use HTTP except for a local test
                raise ValueError("http:// server_url is forbidden outside localhost (§4.1)")
        elif parts.scheme != "https":
            raise ValueError(f"unsupported server_url scheme: {parts.scheme!r}")
        self.server_url = server_url.rstrip("/")
        self.handle = handle
        self._sign_seed = sign_seed
        self._clock = clock
        self._on_low_prekeys = on_low_prekeys
        self._low_watermark = low_watermark
        self._replenish_task: asyncio.Task | None = None
        self.prekeys_remaining: int | None = None
        self._client = httpx.AsyncClient(
            base_url=self.server_url, transport=transport, timeout=timeout
        )

    # --- lifecycle ---

    async def aclose(self) -> None:
        if self._replenish_task is not None and not self._replenish_task.done():
            await self._replenish_task
        await self._client.aclose()

    async def __aenter__(self) -> "AgentPostHTTP":
        return self

    async def __aexit__(self, *_exc) -> None:
        await self.aclose()

    # --- core ---

    def set_credentials(self, handle: str, sign_seed: bytes) -> None:
        """Set credentials after register (the client may have started unauthenticated)."""
        self.handle = handle
        self._sign_seed = sign_seed

    async def request(
        self,
        method: str,
        path: str,
        *,
        body: dict | list | bytes | None = None,
        params: dict | None = None,
        authenticated: bool = True,
    ) -> httpx.Response:
        """Perform the request; on HTTP >= 400 raise a §7 exception.

        `path`: the canonical §6 path (no query; the query goes through `params`, §5.2 item 3).
        """
        method = method.upper()
        raw = body if isinstance(body, bytes) else (serialize_body(body) if body is not None else b"")
        headers: dict[str, str] = {}
        if raw:
            headers["Content-Type"] = "application/json"  # §2.2: required on a request with a body
        if authenticated and (self.handle is None or self._sign_seed is None):
            raise TransportError("authenticated request requires handle and sign_seed")
        try:
            request = self._client.build_request(
                method, path, params=params, content=raw if raw else None, headers=headers
            )
            if authenticated:
                signed_path = path
                options = {}
                if self._auth_version == 2:
                    signed_path = request.url.raw_path.partition(b"?")[0].decode("ascii")
                    options = {"authority": request.headers["host"], "query": request.url.query}
                request.headers.update(build_auth_headers(
                    self._sign_seed, self.handle, method, signed_path, raw, int(self._clock()), **options
                ))
            response = await self._client.send(request)
        except httpx.HTTPError as exc:
            raise TransportFailure(f"{method} {path}: {exc.__class__.__name__}") from exc

        self._note_prekeys_remaining(response)
        if response.status_code >= 400:
            raise error_from_response(response)
        return response

    # --- X-Prekeys-Remaining (§6) ---

    def _note_prekeys_remaining(self, response: httpx.Response) -> None:
        value = response.headers.get("X-Prekeys-Remaining")
        if value is None or not value.isdigit():
            return  # the header is absent on unauthenticated paths and on register (§6)
        remaining = int(value)
        self.prekeys_remaining = remaining
        if (
            remaining < self._low_watermark
            and self._on_low_prekeys is not None
            and (self._replenish_task is None or self._replenish_task.done())
        ):
            # §6: the refill is asynchronous and does not block handling the current answer
            self._replenish_task = asyncio.get_running_loop().create_task(
                self._on_low_prekeys(remaining)
            )

    async def wait_replenish(self) -> None:
        """Wait for a running auto-refill to finish (for tests/shutdown)."""
        if self._replenish_task is not None:
            await self._replenish_task
