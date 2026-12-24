# Architecture

Docking Collar is one process, [cmd/collar](cmd/collar). It loads one
configuration, registers a tool for everything that configuration offers, and
serves those tools over MCP. It has no database and no hosted part.

## How a call is handled

Take an agent that calls `workspace_write_file`.

1. **Transport** ([internal/mcp](internal/mcp)). A stdio client starts the process
   and speaks over its standard input and output. An HTTP client sends a POST to
   `/connector/mcp`. The HTTP listener first checks the `Host` and `Origin`
   headers, so a web page in your browser cannot reach it.
2. **Identity** ([internal/authority](internal/authority)). The bearer's SHA-256
   must match an active key, which names an agent. Over stdio the bearer comes from
   the local configuration. If `oauth` is enabled, a token from an approved
   [login](docs/remote-clients.md#log-in-with-oauth) names one too.
3. **Grants.** The policy file is checked on every call. A tool without a grant is
   not listed and cannot be called.
4. **Handler.** For a file ([internal/tracks](internal/tracks)), the path is opened
   one component at a time, and a symbolic link in it is refused. For a service
   ([internal/adapters](internal/adapters)), the catalog fixes the server, method
   and path, and the arguments must match the schema.
5. **Receipt** ([internal/audit](internal/audit)). A write reserves its receipt
   before it starts. If the receipt cannot be saved, the write does not start.
6. **Result.** The grant is checked once more. Known credentials are removed from
   service results ([internal/redact](internal/redact)). Text from outside is
   wrapped in markers that say it is data, not instructions.

[internal/mailbox](internal/mailbox) holds the message tools, and
[internal/collar](internal/collar) connects all of it to the command line.

## Receipts

Each write returns an `action_id`. `connector_action_receipts` returns the
receipt for it, only to the agent that made the call:

| State | Meaning |
| --- | --- |
| `OBSERVED` | The write took effect. |
| `REFUSED` | Nothing changed. The policy, the arguments or the service said no. |
| `UNKNOWN` | The write may have taken effect, for example when a service did not answer. Check the target before you retry. |

An agent can pass its own `operation_id` with a write. If it repeats the same call
with the same `operation_id`, it gets the first receipt back and nothing runs again.

A receipt holds the agent, the tool, a hash of the arguments, the state and the
time. It never holds the arguments. `receipts.jsonl` takes 10,000 writes, and then
further writes are refused until you start a new `audit_dir`. Refused writes and
finished downloads go to `denials.jsonl`, which rotates at 2 MiB, so they can never fill the
first file. Their oldest receipts are lost over time.

Several processes can share an `audit_dir`. Each append takes a file lock and first reads
what the others added, so records never mix and an `operation_id` runs once across all of
them. A second lock, one for each folder, lets one write at a time change its files. A
write that waits for it longer than 5 seconds gets `CALL_RETRY`, and nothing has changed. The
`.lock` files in `audit_dir` are empty and can stay. New content always goes to a temporary
file first, which then replaces the old one in a single step.

A [file transfer](docs/transfers.md) leaves a receipt in both directions. Message tools have
none; a `request_key` does that job.

## What is trusted

You trust the machine, your user account and the files you write: `collar.json`,
`policy.json`, the catalogs and the keys. They must be outside every shared folder,
and the server refuses to start if they are not. Anyone who can read a key can act
as its agent.

Agents, tool arguments, file contents and service replies are not trusted. In
particular:

- A transfer link and an OAuth token are random 256-bit values. The server keeps only
  their hashes, in memory, and checks the policy again whenever one is used.
- An argument can fill a declared field of a request. It cannot choose the server,
  the method or the path.
- A service request goes only to the declared origin. Redirects are not followed.
  Private, loopback and link-local addresses are refused at connection time unless
  you allow them, and link-local addresses are always refused.
- A redactor removes credentials the server uses, and common credential formats, from
  service results. It is a safety net. Give a service the narrowest key you can.
- The markers around outside text help a model tell data from instructions. They
  cannot force it to.

Folders are protected against paths and links that lead out of them. They are not a
sandbox for other programs that run as the same user.
