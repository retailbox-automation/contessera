"""A 2xx answer that is not a JSON object (a proxy page) is a protocol violation, not a ValueError."""

import asyncio
import inspect

import httpx
import pytest

from agentpost_client.errors import TransportErrorBase
from agentpost_client.transport.api import AgentPostAPI
from agentpost_client.transport.http import AgentPostHTTP, ProtocolViolation


@pytest.mark.parametrize("body", [b"<html>ok</html>", b"", b"[1]", b"\xff"])
def test_every_call_reports_a_non_json_answer(body):
    async def go():
        http = AgentPostHTTP("https://x.example", handle="me", sign_seed=b"\x01" * 32,
                             transport=httpx.MockTransport(lambda _r: httpx.Response(200, content=body)))
        api, checked = AgentPostAPI(http), 0
        args = {"token_or_url": "A" * 43, "msg_ids": ["m"], "msg_id": "01900000-0000-7000-8000-000000000001", "prekeys": [], "handle": "peer",
                "ed25519_pk": "x", "x25519_pk": "x", "envelope": {"v": 1}, "reason": "malformed_plaintext",
                "token": "A" * 43, "invite_id": "x"}
        for name, call in inspect.getmembers(api, inspect.iscoroutinefunction):
            if name.startswith("_"):
                continue
            params = inspect.signature(call).parameters.values()
            need = [args[p.name] for p in params if p.default is p.empty and p.kind is not p.VAR_KEYWORD]
            try:
                await call(*need)
            except TransportErrorBase as exc:
                assert isinstance(exc, ProtocolViolation) and exc.status_code == 200, name
                checked += 1
        return checked

    assert asyncio.run(go()) == 16  # every API call
