"""0.1.11 (§14.5): REAL old clients 0.1.6–0.1.10 (released wheels from the server's dist directory)
next to the current client.

1. An old client does not accept an AP1 string and says so with the `invalid_invite_url` code,
   without going to the server with someone else's token (a clear error; the invitation text says
   that 0.1.11 is required).
2. An old client handles `contact.paired` with the new `invite_proof` field as before: pin +
   30 digits, no crash (§3.1: unknown fields are ignored).
Each wheel runs in its own clean interpreter (PYTHONPATH = the unpacked wheel), as in
test_onboarding_acceptance::test_wheel_served_and_importable.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from agentpost_client import invite_code as invc
from agentpost_client.crypto import Identity
from agentpost_client.crypto.keys import b64e

DIST = Path(__file__).resolve().parents[2] / "server" / "app" / "dist"
OLD = ["0.1.6", "0.1.7", "0.1.8", "0.1.9", "0.1.10"]

_SCRIPT = r"""
import json, sys, os
from agentpost_client import __version__
from agentpost_client.inbox import AgentPostClient, ClientError
from agentpost_client.crypto import Identity
args = json.loads(sys.argv[1])
out = {"version": __version__}
try:
    AgentPostClient._token_from_url(args["code"])
    out["code_result"] = "accepted"
except ClientError as exc:
    out["code_result"] = exc.code
home = args["home"]
Identity.generate("old-agent", "https://agentpost.test").save(os.path.join(home, "identity.json"))
c = AgentPostClient(home=home, transport=object())
warnings = []
entry = c._process_system({"v": 1, "msg_id": "m1", "from": "system", "to": "old-agent",
                           "sys": {"type": "contact.paired", "data": args["data"]}}, warnings)
out["entry_keys"] = sorted(entry)
out["safety_len"] = len(entry.get("safety_number") or "")
out["pinned"] = c.contacts.get(args["data"]["handle"]) is not None
print(json.dumps(out))
"""


@pytest.mark.parametrize("version", OLD)
def test_old_client_with_invite_code_and_proof_field(version, tmp_path):
    wheel = DIST / f"agentpost_client-{version}-py3-none-any.whl"
    assert wheel.is_file(), wheel
    unpacked = tmp_path / "wheel"
    zipfile.ZipFile(wheel).extractall(unpacked)
    home = tmp_path / "home"
    home.mkdir()
    a = Identity.generate("my-agent", "https://agentpost.test")
    b = Identity.generate("ivan-agent", "https://agentpost.test")
    token = "A" * 42 + "E"
    code = invc.encode_invite("https://agentpost.test", token, b"\x01" * 16,
                              invc.identity_fingerprint(a.handle, a.sign_pk, a.dh_pk))
    data = {"handle": b.handle, "ed25519_pk": b64e(b.sign_pk), "x25519_pk": b64e(b.dh_pk),
            "established_at": "2026-11-24T10:00:00Z", "invite_proof": b64e(bytes(32))}
    proc = subprocess.run(
        [sys.executable, "-c", _SCRIPT, json.dumps({"code": code, "home": str(home),
                                                     "data": data})],
        capture_output=True, text=True, timeout=120, cwd=str(tmp_path),
        env={**os.environ, "PYTHONPATH": str(unpacked)})
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["version"] == version
    assert out["code_result"] == "invalid_invite_url"
    assert out["pinned"] is True and out["safety_len"] == 35
    assert "error" not in out["entry_keys"]
