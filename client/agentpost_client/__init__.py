"""Agent Post client: MCP server + CLI + SDK (spec §8).

The package version lives HERE and is repeated only in client/pyproject.toml (checked by
test_version_is_single_sourced): mcp_server and `ap status` take it from here, so the
published wheel, the MCP handshake and the status output never disagree.
"""

__version__ = "0.1.12"

__all__ = ["__version__"]
