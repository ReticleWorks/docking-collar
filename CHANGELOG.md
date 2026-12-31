# Changelog

This project uses [semantic versioning](https://semver.org/). Until 1.0, a minor
version can change the configuration.

## Unreleased

- Every tool and compact router reports all four MCP hints.
- `collar doctor --mcp --http URL` checks sign-in, tool hints and a permitted read.
- Both Hermes Agent starters load schemas on the first turn and show larger catalogs.

## 0.4.0

### Added

- An overview diagram and a full architecture diagram in the README, each with a version
  for small screens.

## 0.3.0

### Added

- 24 starter [packs](packs): 11 read and write, 8 are read-only indexes, and 5 set up a
  workspace or a workflow. `packs/install.sh` adds one to a configuration. Writes stay off
  until the policy grants them.
- [Connecting agents](docs/connecting-agents.md), a guide for local, web and cloud agents,
  scripts and bots, with starter files in [clients](clients).

No pack write has been run against a real service yet. The [pack list](packs/README.md)
says what was checked for each one.

## 0.2.0

### Added

- Several `collar` processes can share one configuration. Servers, stdio clients and local
  commands can all write at the same time.
- `file_transfer_download` and `file_transfer_upload` give an agent a short-lived,
  single-use link for one file, so large files need no base64. Every transfer leaves a
  receipt. The `transfers` settings limit them.
- An optional OAuth 2.1 login with PKCE for web clients that cannot send a key, such as
  ChatGPT. It is off by default. The `oauth` settings enable it.

### Changed

- A local `collar call` can write while a server runs.
- `expected_sha256` also holds between processes that share an `audit_dir`.
- A request with a wrong `Host` header gets status 403 for every path.
- Two folders that agents can write to may not overlap. The server refuses to start.

### Upgrading

- Stop every 0.1.0 process before you start 0.2.0. The old version holds the receipt store
  for as long as it runs.
- A server over HTTP offers the transfer tools to every agent that has the folder grant. See
  [how to turn them off](docs/transfers.md#settings).

## 0.1.0

The first tagged release.

### Added

- macOS support, beside Linux.
- Remote and web clients: an explicit non-loopback listener, `allowed_hosts`,
  working `allowed_origins`, and keys marked for remote use.
- Writes to HTTP services. A catalog marks each operation `read`, `write` or
  `destructive`. Writes need a `service_writes` grant, and destructive operations
  need one by name.
- Receipts for refused writes.
- Catalogs can set fixed headers such as `User-Agent` and `Notion-Version`, and use
  paths that end in a slash.
- `collar version`, and help for every command.
- `path_prefixes` limits an agent to part of a folder.

### Changed

- The Go module is at the root of the repository, so `go install` works.
- URLs in service results are kept. Set `redact_urls` to remove them. Credentials
  are always removed.
- Messages use one JetStream stream, `COLLAR`. Messages from earlier builds are not
  carried over.
- `collar configure --client vscode` writes the current format.
- `doctor`, `list` and other reads work beside a running server.
- Errors name their cause and the grant that is missing.
- Folders can have any name in compact mode and in the `files` profile.

### Fixed

- `agent_message_reply` no longer offers approval fields that nothing could satisfy,
  and requests labelled as high risk can be acknowledged and completed.
- Message waits of 40 seconds or more work over stdio.
- File writes accept `expected_sha256`.
- `collar init --help` prints help and creates nothing.
- Settings that had no effect are removed, and unknown fields are refused.
- A secret file, a policy or a catalog inside a shared folder stops the server.
