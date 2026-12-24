# Starter files for clients

[Connecting agents](../docs/connecting-agents.md) lists every client, its file here and where it
goes. Each file is one complete entry. Replace `/path/to/collar` and `/path/to/my-collar` with
your own paths, and add the entry to the client's file.

- [mcp.json](mcp.json) is the common form. Claude Code, Claude Desktop, Antigravity and Devin
  Desktop all read it. The folders hold the forms of other clients.
- A file with `.http` in its name connects to a running server. The others start `collar`.
- [hosted](hosted/Caddyfile) is for web and cloud agents, and `shell` for
  [CI](shell/github-actions.yml), [scripts and bots](shell/collar.py).

No file contains a key. The HTTP entries read it from the variable `COLLAR_BEARER`.
