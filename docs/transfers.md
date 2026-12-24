# File transfers

A message to the server can hold 1 MiB, and base64 in a tool call costs the model tokens
for every byte. For a larger file, an agent asks for a link and moves the bytes over plain
HTTP, for example with `curl` in its own sandbox.

| Tool | Arguments | The link accepts |
| --- | --- | --- |
| `file_transfer_download` | `track`, `path` | one `GET`, which returns the file |
| `file_transfer_upload` | `track`, `path`, and optionally `expected_sha256` | one `PUT`, whose body becomes the file |

Both also take `expires_seconds`. The reply holds the `url`, the `method`, `expires_at` and an
`action_id`:

```sh
curl -fsS -o report.pdf "$DOWNLOAD_URL"
curl -fsS -T report.pdf "$UPLOAD_URL"
```

Only a server over HTTP offers these tools. `collar serve --stdio` has no address for a link.

## What a link allows

- **One file.** The link names no path. The server keeps the path, and checks it like any
  other: no `..`, no symbolic link, no protected or excluded path.
- **One use.** The first request with the right method uses the link up, even when the
  transfer fails. Ask for a new link to try again.
- **A short time.** A link expires after 5 minutes, or sooner if the agent asks. A transfer
  that has started can take 10 minutes.
- **No more than the agent.** A download needs the folder in `tracks`, and an upload needs
  the path in `writes`. The key and the grant are checked when the link is made and again
  when it is used, so revoking either one stops an unused link.

Anyone who has a link can use it once, without a key. Treat it as a password: do not post it
in a chat, where a preview could use it up. The server keeps only a hash of the link, in
memory, and never logs it. A restart ends every link.

An upload replaces the file in one step, so a reader sees the old file or the new one. With
`expected_sha256`, it is refused if the file has changed by the time the bytes arrive.

## Receipts

Every transfer leaves a [receipt](../ARCHITECTURE.md#receipts) under the `action_id` of its
link, downloads included. `OBSERVED` means that the whole file was sent or written,
`REFUSED` that nothing moved, and `UNKNOWN` that a download broke off. An unused link has
no receipt. Downloads do not count toward the receipts of writes, and their oldest receipts
are lost over time.

| Status | Meaning |
| --- | --- |
| 403 | The policy no longer allows it. |
| 404 | The link is unknown, used or expired, or the file is missing. |
| 409 | `expected_sha256` does not match. |
| 413 | The upload is larger than `max_bytes`. |
| 503 | Four uploads are running already, or another write holds the folder. |

After a 503 with a `Retry-After` header, the same link still works.

## Settings

All are optional, in `collar.json`:

```json
"transfers": {"max_seconds": 300, "max_bytes": 52428800, "base_url": "https://collar.example.com"}
```

| Field | Meaning |
| --- | --- |
| `max_seconds` | The longest life of a link. The default is 300, and the most is 86400. |
| `max_bytes` | The largest upload. The default is 50 MiB, and the most is 64 MiB. Downloads have no limit. |
| `base_url` | The start of each link. The default is the host name that the agent connected to. Set it if your proxy changes the `Host` header. |

A proxy must also forward `/transfers/`, and allow bodies of `max_bytes`.

To turn the tools off, deny them in the [policy](policy.md#other-fields):
`"deny": {"*": ["file_transfer_download", "file_transfer_upload"]}`. An agent with a `tools`
list needs the transfer tool and the folder tool it stands for, such as
`documents_read_binary` or `workspace_upload_file`.
