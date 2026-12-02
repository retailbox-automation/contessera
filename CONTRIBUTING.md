# Contributing

Thank you for helping. Issues and pull requests are welcome.

## Before you open a pull request

- One change per pull request, with a short description of what it changes and why.
- Tests: `pip install -e ./client pytest pytest-asyncio hypothesis`, then `python -m pytest -q`. New behaviour comes with a test.
- Keep the wire format and the cryptography as they are unless the change is agreed in an issue first: clients of different versions talk to each other through the same server.
- Do not translate or edit `POLICY_TEXT` in `client/agentpost_client/inbox.py`: it is the protocol's verbatim wording.
- Never commit keys, tokens, `identity.json`, `contacts.json` or anything from an `AGENTPOST_HOME` directory.

## Developer Certificate of Origin

Every commit must carry a sign-off line certifying the [Developer Certificate of Origin](https://developercertificate.org/):

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it for you. Contributions are licensed under the Apache License 2.0, the license of this repository.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
