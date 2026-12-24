# Configuration

`collar init DIRECTORY` writes a working `collar.json`. Every command reads
`collar.json` in the current folder, or the file you pass with `--config`.

A relative path starts at the folder that holds `collar.json`. An unknown field, a
repeated field or an invalid value stops the command and names the problem. Restart
the server after you edit this file. The [policy](policy.md) needs no restart.

```json
{
  "policy": "policy.json",
  "bearer_file": "keys/writer.token",
  "audit_dir": "state",
  "tracks": [
    {"name": "workspace", "root": "workspace"},
    {"name": "documents", "root": "/home/me/Documents", "read_only": true}
  ],
  "http_services": ["github.json"],
  "mcp_services": []
}
```

| Field | Meaning |
| --- | --- |
| `policy` | Required. The [policy file](policy.md). |
| `audit_dir` | Required. An existing folder for receipts, outside every shared folder. |
| `bearer_file` | The key that stdio clients and local commands use. `--token-file` and the variable `COLLAR_BEARER` override it, in that order. |
| `tracks` | The shared folders. See below. |
| `http_services` | [Catalog files](catalogs.md), one for each HTTP service. |
| `mcp_services` | [Remote MCP servers](catalogs.md#mcp-services). |
| `messaging` | The [message store](messaging.md). |
| `transfers` | Limits for [file transfer links](transfers.md#settings). |
| `oauth` | A [login for web clients](remote-clients.md#log-in-with-oauth). Off by default. |
| `redact_urls` | `true` also removes every URL from service results and messages. The default is `false`: URLs stay. |
| `viewer_url` | The address of a web viewer for your folders. An agent can then paste a link such as `VIEWER_URL/documents/a.md` as a path. |
| `allow_remote` | `true` lets `serve --http` listen on an address that other computers can reach. The same as `--allow-remote`. |
| `allowed_hosts` | Host names, beside loopback, that HTTP requests may use. Names only, without a port. |
| `allowed_origins` | Browser origins that may call the server, such as `https://app.example.com`. A request that carries another `Origin` is refused. |

[Remote clients](remote-clients.md) explains `oauth` and the last three.

## Folders

| Field | Meaning |
| --- | --- |
| `name` | 1 to 32 lowercase letters, digits or underscores, starting with a letter. Not `fs`. |
| `root` | The directory to share. |
| `read_only` | `true` offers no write tools for this folder, whatever the policy says. |
| `protected_prefixes` | Paths in the folder that no agent can change, such as `["archive"]`. |
| `audit_dir` | A receipt folder for this folder only. |

Each folder gets tools that start with its name:

- Read: `list`, `info`, `read`, `read_binary`, `read_files`, `search`
- Write: `write_file`, `write_files`, `append_file`, `edit_file`, `upload_file`,
  `make_dir`, `copy_file`, `move_file`, `move_dir`

The same operations exist with the folder as an argument, for example `fs_read`
with `"track": "documents"`. There is no tool that deletes a file.

`write_file`, `append_file`, `edit_file` and `upload_file` accept
`expected_sha256`. The write is refused if the file has changed since the agent read
it. New files have mode 0600 and new folders 0700. A replaced file keeps its mode.

Limits: a text page is 256 KiB by default and 3 MiB at most, and a written file is
at most 64 MiB. A single message to the server is at most 1 MiB, so one `upload_file`
call holds about 750 KB. Larger files go through [transfer links](transfers.md).

Several `collar` processes can use the same configuration at once. Writes to one folder run
one at a time across all processes that share its `audit_dir`, so `expected_sha256` admits
only one of two writers. Other programs do not take part in this. For the
same reason, two folders that agents can write to may not overlap, unless one is `read_only`.

Do not share a folder that contains `collar.json`, `policy.json`, a catalog, a key, the
file of a [secret reference](#secrets) or an `audit_dir`. The server refuses to start
when you do.

## Secrets

A field whose name ends in `ref` says where to read a secret:

- `env:NAME` reads an environment variable of the server process.
- `file:/absolute/path` reads a file. It must be a regular file with mode 0600 or
  0400, not a symbolic link.

Never write the secret itself in a configuration or catalog file. The server reads it
when it is needed and removes it from every result. It also removes common credential
formats, private keys, logins in URLs, signatures of signed URLs, and Slack and
Discord webhook addresses. `redact_urls` does not change that.

An MCP client usually starts a stdio server without your shell's variables. Set the
variable in the client's configuration, or use `file:`.
