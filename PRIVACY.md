# Privacy Policy

Last updated: 21 December 2026

**defenderskills** (the Agent Skills bundle, the `defenderskills` CLI and the `defenderskills mcp` stdio MCP server, published as the Python package `defenderskills`) is a local-first defensive security toolkit published by Joseph Shenouda at https://github.com/joe-shenouda/defenderskills. It runs on your machine and does not collect, transmit, or sell personal data.

## What defenderskills does not do

- No telemetry, analytics, crash reporting, or usage tracking.
- No outbound network connections, remote API calls, or cloud storage.
- No user accounts, sign-in, authentication tokens, or third-party service integrations.
- It does not upload the files you analyze (email samples, JSONL logs, timelines) or the results it produces anywhere.
- The source tree is checked in CI by a zero-network source audit.

## Data on your machine

- The skills are plain Markdown files with YAML frontmatter; the CLI and MCP server are read-only analyzers written in the Python standard library.
- defenderskills reads only the local files you point it at and prints results to stdout (or returns them over the MCP stdio channel). It does not maintain a database, index, or cloud copy.
- The MCP server (`defenderskills mcp --root .`) speaks JSON-RPC 2.0 over stdin/stdout, exposes six read-only tools, confines file access to the workspace passed via `--root`, and never opens a network listener.

## Distribution

Wheels and source distributions are published on PyPI, releases on GitHub, and the server manifest on the official MCP Registry. Those platforms process downloads under their own privacy policies.

## Data retention and deletion

Nothing is stored by defenderskills, so there is nothing to delete on our side. Remove files you generated yourself as you would any local file, and uninstall the package (`pip uninstall defenderskills`) to remove the tool.

## Contact

Questions about this policy: Joseph Shenouda, info@shenouda.nl, or open an issue at https://github.com/joe-shenouda/defenderskills/issues.
