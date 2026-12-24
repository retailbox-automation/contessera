# agentpost-client

This is the former name of the Contessera connector. Installing it installs [`contessera`](https://pypi.org/project/contessera/), which provides the same `agentpost_client` package and the `agentpost-client` and `ap` commands.

> **Already using an older version?** `uvx contessera` can switch to a new version by itself. First close every process of the old version that uses the same directory, including scheduled jobs (cron) and open chats with the MCP server. The old and the new version must not run side by side on one directory: some letters may be lost.

New installs: `uvx contessera` or `pip install contessera`.

If a wheel of `agentpost-client` 0.1.11 or older was installed with pip, run `pip uninstall agentpost-client` before installing `contessera`: upgrading it in place with pip removes the `agentpost_client` package. If that already happened, `pip install --force-reinstall --no-deps contessera` restores it.

Source: https://github.com/retailbox-automation/contessera
