"""Common base of the client's transport errors: ONE class that the CLI and MCP catch.

Why a separate module: the client used to have two independent trees of "transport
error":

- `inbox.TransportError`: an API-level error (§7): `error` + `status` + `message`;
  raised by test transports and higher-level code;
- `transport.http.TransportError` (+ `TransportFailure`, `ApiResponseError`, ...): what
  ACTUALLY comes from the network.

`cli.main` caught only the first tree, so an ordinary dropped connection on `ap register`
came out as a 91-line traceback (ConnectTimeout on register, then a traceback, then
`identity.json` on disk, then `ap status` answering 401 agent_not_found).
Now both trees inherit this class, and "catch a transport error" is one condition.

The module has NO dependencies on purpose (no httpx, no nacl): the CLI, inbox and the
transport all import it, and it must not pull networking into a process that has not
opened the network yet.
"""

from __future__ import annotations


class TransportErrorBase(Exception):
    """Base of all client transport errors (network, a §7 server answer, contract).

    Attributes: the common minimum any handler may rely on:

    - `error`: a machine-readable code (§7 answers bring it from the server, the others
      use the class default). It is never missing, so `exc.error` is safe without
      `getattr`;
    - `message`: a human-readable explanation without secrets (envelopes, keys and request
      bodies never get into error messages);
    - `transient`: True when there was NO SERVER ANSWER (dropped connection, timeout, DNS):
      such an operation can simply be retried, and the user can be told so in words.
      An error answer (§7) is not transient: a retry returns the same refusal.
    """

    error: str = "transport_failure"
    message: str = ""
    transient: bool = False
