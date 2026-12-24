# Changelog

This project uses [semantic versioning](https://semver.org/). Until 1.0, a minor
version can change the configuration.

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
