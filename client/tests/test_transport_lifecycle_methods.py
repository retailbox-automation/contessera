"""Test invitation, contact and delivery methods using an in-process HTTP stub."""

import uuid

import httpx
import pytest

from agentpost_client.crypto import verify_api_signature
from agentpost_client.crypto.keys import Identity
from agentpost_client.transport import AgentPostAPI, AgentPostHTTP, InviteError, NotPairedError
from agentpost_client.transport.http import ApiResponseError

SERVER = "https://agentpost.example.org"
TOKEN = "A" * 21 + "_" + "b" * 21  # 43 base64url characters (§14.1)


def _client(handler):
    ident = Identity.generate(handle="unit-agent", server_url=SERVER)
    http = AgentPostHTTP(SERVER, handle=ident.handle, sign_seed=ident.sign_seed,
                         transport=httpx.MockTransport(handler))
    return ident, http, AgentPostAPI(http)


def _recorder(status=200, body=None):
    seen: list[httpx.Request] = []

    async def handler(request):
        seen.append(request)
        return httpx.Response(status, json=body if body is not None else {})

    return seen, handler


def _signed_for(ident, request) -> bool:
    return verify_api_signature(ident.sign_pk, request.method, request.url.path, request.content,
                                int(request.headers["X-Timestamp"]), request.headers["X-Nonce"],
                                request.headers["X-Signature"])


async def test_list_invites_is_a_signed_get_and_returns_the_body():
    listing = {"invites": [{"token": TOKEN, "invite_url": f"{SERVER}/i/{TOKEN}",
                            "expires_at": "2026-12-13T00:00:00Z"}]}
    seen, handler = _recorder(body=listing)
    ident, http, api = _client(handler)
    async with http:
        assert await api.list_invites() == listing
    assert seen[0].method == "GET" and seen[0].url.path == "/v1/invites"
    assert _signed_for(ident, seen[0])


@pytest.mark.parametrize("value", [TOKEN, f"{SERVER}/i/{TOKEN}", f"  {SERVER}/i/{TOKEN}/  "])
async def test_revoke_invite_accepts_token_or_link(value):
    seen, handler = _recorder(body={"status": "revoked"})
    ident, http, api = _client(handler)
    async with http:
        assert await api.revoke_invite(value) == {"status": "revoked"}
    assert seen[0].method == "DELETE" and seen[0].url.path == f"/v1/invites/{TOKEN}"
    assert _signed_for(ident, seen[0])


@pytest.mark.parametrize("value", ["", "short", TOKEN + "x", "../../v1/messages",
                                   "https://evil.example/x/" + TOKEN, TOKEN[:-1] + "%"])
async def test_revoke_invite_refuses_malformed_token_without_a_request(value):
    seen, handler = _recorder()
    _, http, api = _client(handler)
    async with http:
        with pytest.raises(ValueError):
            await api.revoke_invite(value)
    assert seen == []


@pytest.mark.parametrize("status,error", [(404, "invite_not_found"), (410, "invite_expired_or_used")])
async def test_revoke_invite_surfaces_server_refusal(status, error):
    _, handler = _recorder(status=status, body={"error": error, "message": "", "details": {}})
    _, http, api = _client(handler)
    async with http:
        with pytest.raises(InviteError) as exc:
            await api.revoke_invite(TOKEN)
    assert exc.value.error == error and exc.value.status_code == status


@pytest.mark.parametrize("method_name,http_method,suffix,answer", [
    ("unpair", "DELETE", "", "unpaired"),
    ("block_contact", "PUT", "/block", "blocked"),
])
async def test_unpair_and_block_hit_the_contact_path(method_name, http_method, suffix, answer):
    seen, handler = _recorder(body={"status": answer})
    ident, http, api = _client(handler)
    async with http:
        assert await getattr(api, method_name)("peer-agent") == {"status": answer}
    assert seen[0].method == http_method
    assert seen[0].url.path == f"/v1/contacts/peer-agent{suffix}"
    assert _signed_for(ident, seen[0])


@pytest.mark.parametrize("method_name", ["unpair", "block_contact"])
@pytest.mark.parametrize("handle", ["", "UP", "peer/../x", "peer agent", "a" * 33, "-peer", "peer?x=1"])
async def test_unpair_and_block_refuse_invalid_handle_without_a_request(method_name, handle):
    seen, handler = _recorder()
    _, http, api = _client(handler)
    async with http:
        with pytest.raises(ValueError):
            await getattr(api, method_name)(handle)
    assert seen == []


async def test_message_status_normalises_uuid_and_returns_the_body():
    key = uuid.uuid4()
    body = {"msg_id": str(key), "status": "issued", "accepted_at": "2026-12-10T00:00:00Z"}
    seen, handler = _recorder(body=body)
    ident, http, api = _client(handler)
    async with http:
        assert await api.message_status(str(key).upper()) == body
    assert seen[0].method == "GET" and seen[0].url.path == f"/v1/messages/{key}/status"
    assert _signed_for(ident, seen[0])


@pytest.mark.parametrize("value", ["", "not-a-uuid", "../../v1/invites", "1234"])
async def test_message_status_refuses_non_uuid_without_a_request(value):
    seen, handler = _recorder()
    _, http, api = _client(handler)
    async with http:
        with pytest.raises(ValueError):
            await api.message_status(value)
    assert seen == []


async def test_message_status_not_found_is_an_opaque_api_error():
    # An unrecognized error code uses the base client error.
    _, handler = _recorder(status=404, body={"error": "message_not_found", "message": "", "details": {}})
    _, http, api = _client(handler)
    async with http:
        with pytest.raises(ApiResponseError) as exc:
            await api.message_status(str(uuid.uuid4()))
    assert exc.value.error == "message_not_found" and exc.value.status_code == 404


async def test_send_after_unpair_gets_not_paired():
    # After unlinking, a later send fails with 403 not_paired.
    _, handler = _recorder(status=403, body={"error": "not_paired", "message": "", "details": {}})
    _, http, _api = _client(handler)
    async with http:
        with pytest.raises(NotPairedError):
            await http.request("POST", "/v1/messages", body={"v": 1})
