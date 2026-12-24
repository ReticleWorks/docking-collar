# Docking Collar

[Docking Collar](https://github.com/ReticleWorks/docking-collar) is a standalone
Go server for the Model Context Protocol (MCP), a universal docking collar, built around one idea: **bring
agents to your work, rather than moving your work into each agent.** Your files,
tools, and shared context stay where they live, and each MCP client docks in
under a local policy that controls exactly what it can read, write, or call. You
can connect local folders, HTTP services, remote MCP tools, and a message
store—and the local quick start needs no accounts or hosted services.

<picture>
  <source media="(max-width: 600px)" srcset="docs/architecture-overview-mobile.svg">
  <img src="docs/architecture-overview.svg" alt="Bring agents to your work. Local, desktop, web and cloud agents, and scripts plug into four ports on Docking Collar: stdio, HTTP, OAuth and CLI. Inside, a policy check comes first, then concurrency, file transfers and NATS JetStream messaging. On the other side are your folders and 24 packs: 11 read and write, 8 read only, and 5 workflows." width="1080">
</picture>

[See the full architecture](#full-architecture)

You set up each service once, and every agent you admit can use it. Moving to
another agent, or adding a second one, needs no new connection to your files or
services. One policy file decides what each agent gets.

## Install

You need [Go](https://go.dev/dl/) 1.26 or newer, on Linux or macOS.

```sh
go install github.com/ReticleWorks/docking-collar/cmd/collar@latest
collar version
```

If the shell cannot find `collar`, add `$(go env GOPATH)/bin` to your `PATH`.
From a checkout, run `go build ./cmd/collar` instead.

Windows is not supported. The file tools rely on Unix file locks and on an
atomic rename that only the Linux and macOS versions have. Docking Collar should
run under WSL 2, which is Linux, but nobody tests that.

## Quick start

Create a working folder. It gets a configuration, a policy, two agents named
`writer` and `reader`, and two folders to share.

<!-- quick-start -->
```sh
collar init my-collar
cd my-collar
collar doctor
```

`doctor` makes real calls. It should report `"authorized_read":true`,
`"scope_refused":true` and `"read_recovered":true`. The commands below act as
`writer` unless you pass another key.

**Use your files.** Read a document, then write one:

```sh
collar call documents_read '{"path":"welcome.txt"}'
collar call workspace_write_file '{"path":"notes/today.md","content":"First note\n"}' | tee written.json
```

**See the policy work.** `reader` has no write grant, so the next call fails. The
refusal names the grant that is missing:

```sh
collar call --token-file keys/reader.token workspace_write_file '{"path":"notes/today.md","content":"Changed\n"}'
```

**Look up what happened.** Every write and every refused write has a receipt:

```sh
id=$(sed -n 's/.*"action_id":"\([^"]*\)".*/\1/p' written.json)
collar call connector_action_receipts "{\"action_id\":\"$id\"}"
```
<!-- /quick-start -->

**Bring in a service.** A catalog is a JSON file that turns an HTTP API into
tools. [catalog.example.json](catalog.example.json) covers two public GitHub
endpoints and needs no account. Save it as `my-collar/github.json`. Then name it
in `collar.json`:

```json
"http_services": ["github.json"]
```

and give it to an agent in `policy.json`:

```json
"writer": {
  "tracks": ["workspace", "documents"],
  "writes": ["workspace"],
  "services": ["github"]
}
```

```sh
collar call github_get_repository '{"owner":"golang","repo":"go"}'
```

The agent can now read about a repository and save notes on it, through one
connection. [Catalogs](docs/catalogs.md) explains credentials and writes.

**Or start from a pack.** There are [24 starter packs](packs/README.md): 11 read & write
(such as GitHub, Notion, Jira, Asana and Obsidian), 8 read-only indexes, and 5 workspace
& workflow packs. From a checkout, with `jq` and `openssl` installed:

```sh
packs/install.sh github my-collar
```

## Connect an agent

`collar configure` prints the entry for a client. With `--apply` it adds the entry
to the client's own configuration file, keeps everything else in that file, and
saves a backup.

```sh
collar configure --client claude --preview
collar configure --client claude --file /path/to/project/.mcp.json --apply
```

| Client | `--client` | `--file` |
| --- | --- | --- |
| Claude Code | `claude` | `.mcp.json` in a project, or `~/.claude.json` for all projects |
| Codex | `codex` | `~/.codex/config.toml` |
| VS Code (Copilot) | `vscode` | `.mcp.json` in a workspace, or `~/.copilot/mcp-config.json` |

Restart the client. Claude Code asks you to approve a new project server. Then try:

> Read welcome.txt in documents, and save a one-line summary to
> notes/summary.md in workspace.

Any other client that runs a local MCP server works too. Its command is
`collar serve --stdio --config /path/to/my-collar/collar.json`.
[Connecting agents](docs/connecting-agents.md) covers more than 20 clients, with
[starter files](clients) to copy.

**Several agents at once.** Stdio clients can run side by side. To share one server
instead, start it over HTTP and connect each client with its own key in
`COLLAR_BEARER`. Each key gets only the grants of its own agent:

```sh
collar serve --http 127.0.0.1:8787
collar configure --client claude --http http://127.0.0.1:8787 --file /path/to/project/.mcp.json --apply
```

**Agents on the web.** Claude.ai, ChatGPT, cloud agents and clients on other
computers can connect through an HTTPS proxy or a tunnel, with a key or with an OAuth
login that you approve. See [remote clients](docs/remote-clients.md).

## What an agent gets

| Tools | From | Examples |
| --- | --- | --- |
| Files | each folder in `tracks` | `documents_read`, `workspace_search`, `workspace_edit_file` |
| Large files | each folder, over HTTP | `file_transfer_download`, `file_transfer_upload` |
| HTTP services | each catalog in `http_services` | `github_get_repository` |
| MCP services | each server in `mcp_services` | `svc_NAME_TOOL` |
| Messages | `messaging` | `agent_message_send`, `agent_message_wait` |
| Session | always | `connector_capabilities`, `describe_tool`, `connector_action_receipts` |

The policy governs all of them. An agent sees only the tools it has a grant for.
A write, to a folder or to a service, is refused unless the policy grants it, and
destructive service operations must be granted by name. The policy is read again
for every call, so a change needs no restart. Known credentials are removed from
what services return.

## Words used here

- **Agent**: a named row in the policy. A client acts as the agent whose key it holds.
- **Key**: a random bearer. The policy holds only its SHA-256.
- **Folder** or **track**: a directory you share under a name.
- **Catalog**: a JSON file that describes the operations of one HTTP service.
- **Receipt**: the stored outcome of one write or refused write.

## Full architecture

<picture>
  <source media="(max-width: 600px)" srcset="docs/architecture-mobile.svg">
  <img src="docs/architecture.svg" alt="Diagram: local agents, editors, web and cloud agents, and scripts connect to Docking Collar, one Go binary for Linux and macOS, through four doors: stdio, HTTP with a key, OAuth 2.1 with PKCE, or the collar command line. A policy check runs on every call. Docking Collar keeps service credentials, records writes, keeps paths inside shared folders, moves large files through single-use links, and runs messaging on NATS JetStream. Your folders, 24 starter packs and the JetStream server stay on your side." width="1080">
</picture>

*Agents dock in and your work stays put. Writes are off until you grant them. Messaging
on NATS JetStream is built in, and uses a [JetStream server that you run](docs/messaging.md).*

[Architecture](ARCHITECTURE.md) explains how a call is checked and what is trusted.

## Documentation

- [Connecting agents](docs/connecting-agents.md): local, web and cloud agents, scripts and bots
- [Packs](packs/README.md): 24 starter packs for services and ways of working
- [Configuration](docs/configuration.md): every field of `collar.json`
- [Policy](docs/policy.md): agents, keys and grants
- [Catalogs](docs/catalogs.md): HTTP and MCP services, credentials and writes
- [Remote clients](docs/remote-clients.md): web and cloud agents over HTTPS, and the OAuth login
- [File transfers](docs/transfers.md): large files through single-use links
- [Messaging](docs/messaging.md): requests and notices between agents
- [Command line](docs/cli.md): every command and option
- [Architecture](ARCHITECTURE.md): how a call is checked, and what is trusted
- [Contributing](CONTRIBUTING.md), [security](SECURITY.md) and the [changelog](CHANGELOG.md)

## Acknowledgments

Thank you to the maintainers of the [Model Context Protocol](https://modelcontextprotocol.io/),
[Go](https://go.dev/), [NATS JetStream](https://nats.io/) and the libraries
listed in [go.mod](go.mod).

## License

Built by Reticle Works. Docking Collar is available under the
[MIT License](LICENSE) (`Copyright (c) 2026 Reticle Works`). See the
[third-party notices](THIRD_PARTY_NOTICES.md) for dependency and Unicode terms.
