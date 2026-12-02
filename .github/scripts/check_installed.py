"""Checks an installed connector: the commands start and the MCP server lists its tools.

Run with the Python of the environment where the wheel is installed:
    python .github/scripts/check_installed.py
"""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

EXPECTED_TOOLS = 13


async def list_tools(command: str, home: str) -> list[str]:
    params = StdioServerParameters(command=command, args=[], env={**os.environ, "AGENTPOST_HOME": home})
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return sorted(t.name for t in (await session.list_tools()).tools)


def main() -> int:
    bindir = os.path.dirname(sys.executable)
    failures = 0
    with tempfile.TemporaryDirectory() as home:
        for name in ("contessera", "agentpost-client"):
            path = shutil.which(name, path=bindir) or shutil.which(name)
            if not path:
                print(f"FAIL {name}: command not found")
                failures += 1
                continue
            tools = asyncio.run(list_tools(path, home))
            ok = len(tools) == EXPECTED_TOOLS
            failures += not ok
            print(f"{'OK' if ok else 'FAIL'} {name}: {len(tools)} tools {','.join(tools)}")
        ap = shutil.which("ap", path=bindir) or shutil.which("ap")
        rc = subprocess.run([ap, "--help"], capture_output=True, env={**os.environ, "AGENTPOST_HOME": home}).returncode if ap else -1
        failures += rc != 0
        print(f"{'OK' if rc == 0 else 'FAIL'} ap --help: rc {rc}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
