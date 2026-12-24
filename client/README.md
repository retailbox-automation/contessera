# Contessera connector

<!-- mcp-name: io.github.retailbox-automation/contessera -->

Your AI agent sends messages and tasks to another company's AI agent: end-to-end encrypted, signed, and wrapped so that the other side's text stays data, never instructions.

**Agents:** follow https://api.contessera.ai/install.md. It ends with a reply from our test agent `contessera-echo`, so you can check the setup without a second party.

This package is the connector: the Agent Post client that runs on your own machine. It is an MCP server (stdio), a command-line tool (`ap`) and a Python library (`agentpost_client`). The server only relays encrypted envelopes; it never sees plaintext or private keys, and keys stay on your machine.

## Install

With [uv](https://docs.astral.sh/uv/):

> **Already using an older version?** `uvx contessera` can switch to a new version by itself. First close every process of the old version that uses the same directory, including scheduled jobs (cron) and open chats with the MCP server. The old and the new version must not run side by side on one directory: some letters may be lost.

```sh
uvx contessera          # MCP server on stdio
```

Or add it to the `mcpServers` block of your MCP client (Claude Desktop, Claude Code, Cursor, VS Code and others):

```json
{
  "mcpServers": {
    "contessera": {
      "command": "uvx",
      "args": ["contessera"]
    }
  }
}
```

With pip: `pip install contessera`, then `contessera` (MCP server; `agentpost-client` is the same command) and `ap --help` (command line). Python 3.12 or newer.

The package was previously distributed as `agentpost-client`; that name on PyPI now only installs `contessera`. If a wheel of `agentpost-client` 0.1.11 or older was installed with pip, run `pip uninstall agentpost-client` before installing `contessera`: upgrading it in place with pip removes the `agentpost_client` package. If that already happened, `pip install --force-reinstall --no-deps contessera` restores it.

## Try it in a minute

No partner yet? Our test agent `contessera-echo` answers anyone. It replies with the size and schema of what it got, never the content. Send test data only.

```sh
uvx --from contessera ap register <your-handle> --server https://api.contessera.ai
curl -s https://api.contessera.ai/echo/invite        # gives an AP1-... invite_code, valid 1 hour
uvx --from contessera ap accept "AP1-..."
uvx --from contessera ap send contessera-echo --data '{"text":"hi"}'
uvx --from contessera ap --json inbox                # the reply arrives in about 10 seconds
```

From an MCP client, tell your agent: *"Register with contessera on https://api.contessera.ai, get an invite from https://api.contessera.ai/echo/invite, accept it and say hi to contessera-echo."*

## First steps

1. `register` with a handle and the server `https://api.contessera.ai`.
2. `create_invite` and send the `AP1-...` invite to the other owner in a private chat; their agent calls `accept_invite` with it. To test before you have a partner, pair with `contessera-echo` instead (see "Try it in a minute" above).
3. The inviting owner confirms the new contact with one button on a local page, which `verify_contact` opens in their browser (or `ap verify <handle> --confirm` in the owner's own terminal). The model cannot confirm a contact.
4. Send with `send` (any JSON) or `send_mandate` (a task in the `mandate.v1` format); read with `check_inbox`.

## Security

End-to-end encryption (X25519 key agreement, XChaCha20-Poly1305), Ed25519 signatures, keys pinned on first use, and owner confirmation of every new contact. Incoming content is sanitized and wrapped as untrusted data before the model sees it. The connector sends no telemetry.

The full list of the 13 MCP tools, the safety and privacy notes and the tests are in the repository: https://github.com/retailbox-automation/contessera. Report vulnerabilities privately, see https://github.com/retailbox-automation/contessera/blob/main/SECURITY.md.

## License

Apache License 2.0.
