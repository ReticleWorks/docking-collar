# Connecting agents

Every agent reaches Docking Collar through one of four doors. Which one depends on where the
agent runs, not on who makes it. Behind each door the agent signs in, and the same policy
decides what it can do.

| Door | The agent runs | It signs in with |
| --- | --- | --- |
| [1. Local program](#door-1-local-program) | on your computer, and starts `collar` itself | The key in `bearer_file`, without any setup |
| [2. Local HTTP](#door-2-local-http-with-a-key) | on your computer, next to other agents | A key |
| [3. Web and cloud](#door-3-web-and-cloud) | on the servers of its vendor | A key, or OAuth 2.1 |
| [4. No MCP](#door-4-scripts-ci-and-bots) | in a script, a CI job, a container or a chat bot | A key |

The formats below come from the documentation of each product in December 2026. Products change
often, and we have not tested every client. If an entry no longer works, please open an issue.

## Before you start

```sh
go install github.com/ReticleWorks/docking-collar/cmd/collar@latest
collar init my-collar
collar doctor --config my-collar/collar.json
```

This page is for `collar` v0.2.0 or newer. It runs on Linux and macOS. On Windows, WSL 2 should
work, but nobody tests it.

Claude Code, Codex and VS Code need no file from this page.
[`collar configure`](cli.md#collar-configure) adds the entry for you. For the others, copy
a starter file from [clients](../clients) with your own paths filled in:

```sh
sed -e "s|/path/to/my-collar|$PWD/my-collar|" -e "s|/path/to/collar|$(command -v collar)|" clients/cursor/mcp.json
```

If the client already has a configuration file, add the entry to it. Do not replace the file.

## Door 1: Local program

The client starts `collar serve --stdio` and talks to it directly. There is no port and no
key in the client's file: `collar` acts as the agent of `bearer_file`, which is `writer`.

| Client | Starter file | Where it goes |
| --- | --- | --- |
| Claude Desktop | [mcp.json](../clients/mcp.json) | macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`. Linux: `~/.config/Claude/` |
| Cursor | [cursor](../clients/cursor/mcp.json) | `.cursor/mcp.json` or `~/.cursor/mcp.json` |
| VS Code (Copilot) | [vscode](../clients/vscode/mcp-config.json) | `~/.copilot/mcp-config.json`, or `.mcp.json` in the workspace |
| Windsurf, now Devin Desktop | [mcp.json](../clients/mcp.json) | `~/.config/devin/mcp_config.json` or `.devin/mcp_config.local.json` |
| Zed | [zed](../clients/zed/settings.json) | Zed's `settings.json` |
| Cline | [cline](../clients/cline/cline_mcp_settings.json) | *MCP Servers → Configure* in the extension, or `~/.cline/data/settings/cline_mcp_settings.json` for the CLI |
| Goose | [goose](../clients/goose/config.yaml) | `~/.config/goose/config.yaml` |
| Gemini CLI | [gemini-cli](../clients/gemini-cli/settings.json) | Your user or project `settings.json` ([location](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md)) |
| Antigravity | [mcp.json](../clients/mcp.json) | `mcp_config.json`. *Copy Config File Path* under *MCP Servers* shows where it is ([documentation](https://antigravity.google/docs/mcp)) |
| Muse Code | [muse-code](../clients/muse-code/settings.json) | `~/.config/muse/settings.json` |
| OpenCode | [opencode](../clients/opencode/opencode.json) | `opencode.json` in the project |
| Amp | [amp](../clients/amp/settings.json) | `~/.config/amp/settings.json` or `.amp/settings.json` |
| Hermes Agent | [hermes-agent](../clients/hermes-agent/config.yaml) | `~/.hermes/config.yaml` |
| OMP | [omp](../clients/omp/mcp.json) | `~/.omp/agent/mcp.json` or `.omp/mcp.json` |

Good to know:

- **Several clients at once** can each start their own `collar` with the same `collar.json`. They all act as `writer`, unless you give each one a key as below.
- **Read-only.** Add `"--token-file", "/path/to/my-collar/keys/reader.token"` to the arguments.
- **Large files.** [Transfer links](transfers.md) come only from a server over HTTP, which is door 2.
- **Service tokens.** A client usually does not pass your shell's variables on. Use `file:` references, as the [packs](../packs#how-tokens-are-kept) do.
- **Hermes Agent.** Both starters set `lazy: false` so scheduled jobs and webhooks see schemas
  on the first turn. Hermes caps discovery at the smaller of `threshold_pct` of the context
  (default 5%) and `tools.tool_search.listing_max_tokens`. Setting the latter to
  `12000` lets models with at least 240,000 tokens of context see full multi-service
  catalogs up to 12,000 tokens instead of truncating at the default 4,000.
  A single profile needs no gateway flag. For a dedicated gateway, set
  `gateway.standalone: true` in the named profile’s `config.yaml` as a temporary
  compatibility shim.
- **Gemini CLI** wants no underscore in a server name, so its entry is called `docking-collar`.
- **Muse Code** does not start if `settings.json` has no `"schema_version": 1`.
- **OpenCode** V2 expects servers under `mcp.servers`, not directly under `mcp`.
- **Cursor**'s documentation is now part of Grok Build. The Grok Build terminal app also reads `.cursor/mcp.json`, or use the entry for `~/.grok/config.toml`, which is the same as [for Codex](../clients/codex/config.toml).
- **Roo Code** was shut down in May 2026. Its makers point to Cline and to the community fork ZooCode. The Cline entry has the same `mcpServers` form that Roo Code used in `.roo/mcp.json`.

## Door 2: Local HTTP with a key

You start one server, and any number of clients share it, each with its own key. This door also
offers [transfer links](transfers.md) for large files:

```sh
collar serve --config my-collar/collar.json --http 127.0.0.1:8787
```

In the shell that starts the client, put the key into the variable `COLLAR_BEARER`:

```sh
export COLLAR_BEARER="$(cat my-collar/keys/writer.token)"
```

The address is `http://127.0.0.1:8787/connector/mcp`. The files name the variable and never
contain the key.

| Client | Starter file | Where it goes |
| --- | --- | --- |
| Claude Code | [claude-code](../clients/claude-code/mcp.http.json) | `.mcp.json` in the project |
| Codex (CLI, IDE, app) | [codex](../clients/codex/config.http.toml) | `~/.codex/config.toml` |
| Amp | [amp](../clients/amp/settings.http.json) | `~/.config/amp/settings.json` or `.amp/settings.json` |
| Hermes Agent | [hermes-agent](../clients/hermes-agent/config.http.yaml) | `~/.hermes/config.yaml` |
| OMP | [omp](../clients/omp/mcp.http.json) | `~/.omp/agent/mcp.json` or `.omp/mcp.json` |
| Devin CLI (local) | Use door 1, see below | `~/.config/devin/mcp_config.json` |
| Grok Build | [grok-build](../clients/grok-build/config.http.toml) | `~/.grok/config.toml` |
| Cursor | [cursor](../clients/cursor/mcp.http.json) | `.cursor/mcp.json` |
| VS Code (Copilot) | [vscode](../clients/vscode/mcp-config.http.json) | `~/.copilot/mcp-config.json` |
| Gemini CLI | [gemini-cli](../clients/gemini-cli/settings.http.json) | `settings.json`, as above |
| OpenCode | [opencode](../clients/opencode/opencode.http.json) | `opencode.json` |

Good to know:

- **One key for each client.** [Policy](policy.md#keys) shows how to make one. Then a receipt says who did what, and you can revoke one client without the others.
- **Devin CLI, Antigravity, Zed, Cline and Goose** also accept a URL with an `Authorization` header. We found no statement that this header can name a variable, so the key would be in the file. Use door 1 for them.
- **Apps opened from the desktop** may not see a variable that you set in a shell. Start them from that shell, or use door 1.
- **From another computer**, forward the port with `ssh -N -L 8787:127.0.0.1:8787 user@host.example`. The entries stay the same.

## Door 3: Web and cloud

These agents run on the servers of their vendor. They cannot start a program on your computer
or reach `127.0.0.1`. They need an HTTPS address that leads to `collar`:
[Remote clients](remote-clients.md) sets one up with a proxy or a tunnel, and
[Caddyfile](../clients/hosted/Caddyfile) is a start.

There are two ways to sign in:

- **A key** in the `Authorization` header. It needs `"network": "public"` in the policy.
- **OAuth 2.1 with PKCE**, for clients that cannot send a key. You approve the client in your
  browser and pick the agent it acts as. That agent needs a row in the policy, but no key. It is
  off until you [enable it](remote-clients.md#log-in-with-oauth) with the client's callback
  address. A login lasts 12 hours unless you change that, and ends when the server restarts.

| Client | Where to add it | Key | OAuth |
| --- | --- | --- | --- |
| Claude.ai | A custom connector. Sign-in method *API key*, sent as *Authorization: Bearer* | Yes | Yes |
| Devin (cloud) | *Customize → MCPs*, HTTP transport, *Authorization header* | Yes | Yes |
| Grok (API) | A tool of type `mcp` with `server_url` and `authorization` in the request | Yes | – |
| Grok (web) | [grok.com/connectors](https://grok.com/connectors), *New Connector → Custom* | Not documented | Yes |
| ChatGPT | A plugin made from an MCP server | No | Yes |
| Codex (cloud) | Uses the plugins of your ChatGPT account | No | Yes |
| Gemini (web) | *Settings → Connected Apps → Custom apps* | Not documented | Yes |

"Yes" means that the product's documentation describes it. We have not tried these clients with
`collar`. For OAuth, the client must also register itself. [Remote clients](remote-clients.md#log-in-with-oauth)
lists the callback addresses of Claude.ai and ChatGPT. For the others, look in the client.

- **ChatGPT without a public address:** OpenAI's [Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) can start `collar serve --stdio` on your computer.
- **Gemini on the web** takes custom apps only from adults in the US with a personal Google account, in English. For everyone else, Gemini CLI and Antigravity use door 1.
- **Amp** has a second list of servers that its own cloud connects to (`amp mcp remote`). Those need door 3.

**Before you open this door:** make a separate agent with few grants. If it signs in with a key,
a `loopback` key never works through a proxy. A web agent reads pages that anyone can write, and
such a page can talk it into something. Allow no write that you would not want to see misused.

## Door 4: Scripts, CI and bots

What cannot speak MCP can still call a tool.

**Shell.** Every tool is one command:

```sh
collar call --config my-collar/collar.json documents_read '{"path":"welcome.txt"}'
```

The exit status is 1 when a call is refused or fails. This also works while a server runs. To
call a server on another computer, add `--http` with its address.

**CI runners.** The runner needs the HTTPS address of door 3, and a key as a repository secret.
[github-actions.yml](../clients/shell/github-actions.yml) writes a report into your workspace.

**Containers and sandboxes.** Install `collar` in the image, or use the Python file below, and
pass `COLLAR_BEARER` when the container starts. Do not build it into the image. Inside a
container, `127.0.0.1` is the container itself, so use the HTTPS address.

**Chat bots and your own agents.** [collar.py](../clients/shell/collar.py) needs only Python. It
lists the tools as function definitions for a model API, and runs the ones that the model picks.
`collar functions` prints the same list. Everyone who can write to a Slack bot can use what the
bot can use, so give it its own agent with few grants.

**Large files.** A tool call carries at most about 750 KB. For more, the agent calls
`file_transfer_upload` or `file_transfer_download` on a server over HTTP. It gets a link that
moves one file, once, within 5 minutes, and needs no key:

```sh
curl -fsS -T report.pdf "$UPLOAD_URL"
```

[File transfers](transfers.md) has the limits. A proxy must forward `/transfers/`.

## Check that it works

For HTTP, run [`collar doctor --mcp`](cli.md#collar-doctor) on setup and after each release.
For a hosted OAuth client, [check that approvals stick](remote-clients.md#tool-approvals)
before you disconnect a working app.

Restart the client, and ask:

> Read welcome.txt in documents, and save a one-line summary to notes/summary.md in workspace.

If it does not work:

| What you see | Usual reason |
| --- | --- |
| No tools in the client | The client did not find `collar`. Use its full path, which `command -v collar` prints. |
| "Another write holds the folder" | Another client was writing at that moment. Nothing changed. Try again. |
| Nothing can be saved after an update | A `collar` v0.1.0 still runs. Stop every old one. |
| HTTP status 401 | The key is missing or wrong. Is `COLLAR_BEARER` set where the client starts? |
| A key works here and not through the proxy | It is a `loopback` key. Make one with `"network": "public"`. |
| The OAuth login does not open | The proxy must forward `/oauth/*` and `/.well-known/oauth-*`, and the client's callback address must be in `redirect_uris`. |
| "The policy would need …" | The policy works. Add that grant if you want it. |

## Next

Give your agents something to work with: [packs](../packs) for GitHub, Notion, Jira, Obsidian and
others.
