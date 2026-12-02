"""transport/http.py: the §5.1–§5.2 signature, X-Prekeys-Remaining (§6), §7 errors → exceptions.

Unit level: httpx.MockTransport (no server and no database).
"""

import asyncio
import base64
import json

import httpx
import pytest

from agentpost_client.crypto import (
    api_signing_string,
    verify_api_signature,
)
from agentpost_client.crypto.keys import Identity
from agentpost_client.transport import (
    AgentPostHTTP,
    ApiResponseError,
    AuthenticationError,
    HandleTakenError,
    InviteError,
    NotPairedError,
    ProtocolViolation,
    RateLimitedError,
    TransportFailure,
    ValidationError,
)

SERVER = "https://agentpost.example.org"


def make_identity(handle="unit-agent") -> Identity:
    return Identity.generate(handle=handle, server_url=SERVER)


def capture_transport(captured: list, status=200, body=None, headers=None):
    async def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            status, json=body if body is not None else {"ok": True}, headers=headers or {}
        )

    return httpx.MockTransport(handler)


def client_for(ident: Identity, transport, **kwargs) -> AgentPostHTTP:
    return AgentPostHTTP(
        SERVER, handle=ident.handle, sign_seed=ident.sign_seed, transport=transport, **kwargs
    )


# ---------------------------------------------------------------------------
# §5.1/§5.2: headers and signature
# ---------------------------------------------------------------------------


async def test_signed_request_carries_four_headers_and_valid_signature():
    ident = make_identity()
    captured: list[httpx.Request] = []
    async with client_for(ident, capture_transport(captured)) as client:
        await client.request("POST", "/v1/prekeys", body={"prekeys": []})

    req = captured[0]
    for header in ("X-Agent-Handle", "X-Timestamp", "X-Nonce", "X-Signature"):
        assert header in req.headers, header
    assert req.headers["X-Agent-Handle"] == ident.handle
    # §5.1: the nonce is base64 of 16 bytes → 24 characters, '==' at the end
    nonce = req.headers["X-Nonce"]
    assert len(nonce) == 24 and nonce.endswith("==")
    assert len(base64.b64decode(nonce, validate=True)) == 16
    # the signature is valid over the body bytes ACTUALLY sent (§5.2 item 4)
    assert verify_api_signature(
        ident.sign_pk,
        "POST",
        "/v1/prekeys",
        req.content,
        int(req.headers["X-Timestamp"]),
        nonce,
        req.headers["X-Signature"],
    )
    # the body is a single serialization, compact JSON
    assert req.content == b'{"prekeys":[]}'
    assert req.headers["Content-Type"] == "application/json"


async def test_get_signs_empty_body_and_excludes_query():
    ident = make_identity()
    captured: list[httpx.Request] = []
    async with client_for(ident, capture_transport(captured)) as client:
        await client.request("GET", "/v1/messages", params={"limit": 5, "offset": 10})

    req = captured[0]
    assert req.url.query == b"limit=5&offset=10"
    # §5.2 item 3: the path is signed WITHOUT the query; §5.2 item 4: body_hash of an empty body
    assert verify_api_signature(
        ident.sign_pk,
        "GET",
        "/v1/messages",
        b"",
        int(req.headers["X-Timestamp"]),
        req.headers["X-Nonce"],
        req.headers["X-Signature"],
    )
    signing = api_signing_string(
        "GET", "/v1/messages", b"", int(req.headers["X-Timestamp"]), req.headers["X-Nonce"]
    )
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in signing
    assert "?" not in signing


async def test_nonce_unique_per_request():
    ident = make_identity()
    captured: list[httpx.Request] = []
    async with client_for(ident, capture_transport(captured)) as client:
        for _ in range(5):
            await client.request("GET", "/v1/prekeys/count")
    nonces = [r.headers["X-Nonce"] for r in captured]
    assert len(set(nonces)) == 5  # §5.3: the nonce is single-use, fresh on every request


async def test_unauthenticated_request_has_no_auth_headers():
    ident = make_identity()
    captured: list[httpx.Request] = []
    async with client_for(ident, capture_transport(captured, status=201)) as client:
        await client.request(
            "POST", "/v1/agents/register", body={"handle": "x"}, authenticated=False
        )
    req = captured[0]
    for header in ("X-Agent-Handle", "X-Timestamp", "X-Nonce", "X-Signature"):
        assert header not in req.headers


async def test_missing_credentials_fail_before_network():
    captured: list[httpx.Request] = []
    async with AgentPostHTTP(SERVER, transport=capture_transport(captured)) as client:
        with pytest.raises(Exception, match="handle and sign_seed"):
            await client.request("GET", "/v1/prekeys/count")
    assert captured == []


def test_http_scheme_rejected_outside_localhost():
    # §4.1: the client MUST NOT use plain HTTP, except for a local integration test
    with pytest.raises(ValueError, match="4.1"):
        AgentPostHTTP("http://agentpost.example.org")
    AgentPostHTTP("http://localhost:8080")  # localhost is allowed
    AgentPostHTTP("http://testserver", allow_http=True)  # explicit opt-in for ASGI tests


# ---------------------------------------------------------------------------
# §7: error codes → exceptions
# ---------------------------------------------------------------------------


def error_transport(status: int, error: str, details=None, headers=None):
    body = {"error": error, "message": "boom", "details": details or {}}
    return capture_transport([], status=status, body=body, headers=headers)


async def test_rate_limited_maps_with_retry_after():
    ident = make_identity()
    details = {"limit": 120, "window_seconds": 86400, "retry_after": 137}
    transport = error_transport(429, "rate_limited", details, headers={"Retry-After": "137"})
    async with client_for(ident, transport) as client:
        with pytest.raises(RateLimitedError) as exc_info:
            await client.request("POST", "/v1/messages", body={})
    err = exc_info.value
    assert err.status_code == 429
    assert err.retry_after == 137  # §4.3: Retry-After = delta-seconds
    assert err.details["limit"] == 120


async def test_auth_error_codes_map_to_authentication_error():
    ident = make_identity()
    for code in ("invalid_signature", "clock_skew", "replay_detected", "agent_not_found"):
        async with client_for(ident, error_transport(401, code)) as client:
            with pytest.raises(AuthenticationError) as exc_info:
                await client.request("GET", "/v1/prekeys/count")
        assert exc_info.value.error == code


async def test_error_class_mapping_by_code():
    ident = make_identity()
    cases = [
        (403, "not_paired", NotPairedError),
        (410, "invite_expired_or_used", InviteError),
        (409, "cannot_accept_own_invite", InviteError),
        (400, "malformed_envelope", ValidationError),
        (413, "envelope_too_large", ValidationError),
        (409, "duplicate_msg_id", ValidationError),
    ]
    for status, code, exc_class in cases:
        async with client_for(ident, error_transport(status, code)) as client:
            with pytest.raises(exc_class) as exc_info:
                await client.request("GET", "/v1/messages")
        assert exc_info.value.error == code
        assert type(exc_info.value) is exc_class


async def test_handle_taken_exposes_suggestions():
    ident = make_identity()
    details = {"suggestions": ["a-2", "a-ai", "a-7x2q"]}
    async with client_for(ident, error_transport(409, "handle_taken", details)) as client:
        with pytest.raises(HandleTakenError) as exc_info:
            await client.request("POST", "/v1/agents/register", body={}, authenticated=False)
    assert exc_info.value.suggestions == ["a-2", "a-ai", "a-7x2q"]


async def test_unknown_error_code_stays_opaque_base_class():
    # §7: an unknown code is an opaque generic error; we do not guess its meaning
    ident = make_identity()
    async with client_for(ident, error_transport(418, "future_code")) as client:
        with pytest.raises(ApiResponseError) as exc_info:
            await client.request("GET", "/v1/messages")
    assert type(exc_info.value) is ApiResponseError
    assert exc_info.value.error == "future_code"


async def test_non_conforming_error_body_is_protocol_violation():
    ident = make_identity()

    async def handler(_request):
        return httpx.Response(500, text="Internal Server Error")

    async with client_for(ident, httpx.MockTransport(handler)) as client:
        with pytest.raises(ProtocolViolation):
            await client.request("GET", "/v1/messages")


async def test_network_error_wrapped_as_transport_failure():
    ident = make_identity()

    async def handler(_request):
        raise httpx.ConnectError("refused")

    async with client_for(ident, httpx.MockTransport(handler)) as client:
        with pytest.raises(TransportFailure):
            await client.request("GET", "/v1/messages")


# ---------------------------------------------------------------------------
# §6: X-Prekeys-Remaining and automatic refill
# ---------------------------------------------------------------------------


async def test_prekeys_remaining_parsed_and_low_watermark_triggers_callback():
    ident = make_identity()
    calls: list[int] = []

    async def on_low(remaining: int) -> None:
        calls.append(remaining)

    captured: list[httpx.Request] = []
    transport = capture_transport(captured, headers={"X-Prekeys-Remaining": "7"})
    async with client_for(ident, transport, on_low_prekeys=on_low) as client:
        await client.request("GET", "/v1/prekeys/count")
        assert client.prekeys_remaining == 7
        await client.wait_replenish()
    assert calls == [7]  # §6: < 10 → start a refill


async def test_no_callback_at_or_above_watermark():
    ident = make_identity()
    calls: list[int] = []

    async def on_low(remaining: int) -> None:
        calls.append(remaining)

    transport = capture_transport([], headers={"X-Prekeys-Remaining": "10"})
    async with client_for(ident, transport, on_low_prekeys=on_low) as client:
        await client.request("GET", "/v1/prekeys/count")
        await client.wait_replenish()
    assert calls == []  # exactly 10 is NOT below 10
    assert client.prekeys_remaining == 10


async def test_replenish_not_retriggered_while_in_flight():
    ident = make_identity()
    started = asyncio.Event()
    release = asyncio.Event()
    calls: list[int] = []

    async def on_low(remaining: int) -> None:
        calls.append(remaining)
        started.set()
        await release.wait()

    transport = capture_transport([], headers={"X-Prekeys-Remaining": "3"})
    async with client_for(ident, transport, on_low_prekeys=on_low) as client:
        await client.request("GET", "/v1/prekeys/count")
        await started.wait()
        # a second low answer while a refill is running does not start a second one
        await client.request("GET", "/v1/prekeys/count")
        release.set()
        await client.wait_replenish()
    assert calls == [3]


async def test_missing_prekeys_header_leaves_state_untouched():
    ident = make_identity()
    async with client_for(ident, capture_transport([], status=201)) as client:
        await client.request(
            "POST", "/v1/agents/register", body={"handle": "x"}, authenticated=False
        )
    assert client.prekeys_remaining is None  # §6: register has no such header


async def test_body_bytes_passthrough_signed_as_is():
    """A bytes body (an already serialized envelope) is signed byte for byte."""
    ident = make_identity()
    captured: list[httpx.Request] = []
    raw = json.dumps({"v": 1, "msg_id": "x"}, separators=(",", ":")).encode()
    async with client_for(ident, capture_transport(captured, status=201)) as client:
        await client.request("POST", "/v1/messages", body=raw)
    req = captured[0]
    assert req.content == raw
    assert verify_api_signature(
        ident.sign_pk,
        "POST",
        "/v1/messages",
        raw,
        int(req.headers["X-Timestamp"]),
        req.headers["X-Nonce"],
        req.headers["X-Signature"],
    )
