# Policy

`policy.json` says which agents exist and what each may do. It is read again for
every call, so a change takes effect at once. Replace the file in one step, for
example with `mv`. While the file is invalid, every call is refused and the server
log names the problem.

```json
{
  "agents": {
    "writer": {
      "tracks": ["workspace", "documents"],
      "writes": ["workspace/drafts", {"path": "workspace/reports", "until": "2027-03-31"}],
      "services": ["github", "tasks"],
      "service_writes": ["tasks/create_task"]
    },
    "reader": {"tracks": ["documents"]}
  },
  "keys": {
    "writer": {"agent": "writer", "sha256": "…64 hexadecimal digits…", "network": "loopback"},
    "reader": {"agent": "reader", "sha256": "…64 hexadecimal digits…", "network": "public"}
  }
}
```

## Agents

Every field is optional. A missing field grants nothing, except `tools`.

| Field | Meaning |
| --- | --- |
| `tracks` | Folders the agent can read. |
| `writes` | Folders, or paths in them, that the agent can change. An entry can have an `until` date. |
| `path_prefixes` | Limits the agent to one part of a folder: `{"documents": "team/plans"}`. |
| `exclude_paths` | Paths the agent cannot read or change: `["documents/private"]`. |
| `services` | [HTTP and MCP services](catalogs.md) the agent can read from. |
| `service_writes` | Service operations that change data. See below. |
| `messages` | `true` gives the agent a [mailbox](messaging.md). |
| `messages_admin` | `true` also lets it read the messages of others, list every open request, and answer or stop any request. It needs `messages` too. |
| `tools` | If present, the agent can call only these tools, and still needs the grant for each. `connector_capabilities` always works. [Transfer links](transfers.md#settings) need two names. |
| `revoked`, `from`, `until` | Turns the agent off, or limits it to dates such as `2027-03-31` (UTC, inclusive). |

A write needs only its `writes` entry. Add the folder to `tracks` as well if the agent
should read it.

## Writes to services

An operation is `read`, `write` or `destructive`. Its catalog says which.

| The agent has | read | write | destructive |
| --- | --- | --- | --- |
| `"services": ["tasks"]` | yes | no | no |
| and `"service_writes": ["tasks/create_task"]` | yes | only `create_task` | no |
| and `"service_writes": ["tasks"]` | yes | yes | no |
| and `"service_writes": ["tasks", "tasks/delete_task"]` | yes | yes | only `delete_task` |

The name after the slash is the `operation` of the route, not its tool name. Each write
and each refused write leaves a [receipt](../ARCHITECTURE.md#receipts).

## Keys

A key is a random string that a client sends as its bearer. The policy holds only its
SHA-256. An agent can have several keys.

| Field | Meaning |
| --- | --- |
| `agent` | The agent this key acts as. The default is the name of the key entry. |
| `sha256` | The digest of the bearer. |
| `network` | `loopback`: only stdio and direct connections from this computer. `public`: also connections through a proxy or from other computers. |
| `revoked`, `from`, `until` | As for an agent. |

To make a key:

```sh
umask 077
openssl rand -hex 32 > keys/cloud.token
printf %s "$(cat keys/cloud.token)" | shasum -a 256
```

Put the printed digest in a new `keys` entry. Give each client its own key, so that you
can revoke one without the others.

## Other fields

- `deny` removes tools from an agent, or from everyone with `"*"`:
  `{"*": ["workspace_move_dir"], "reader": ["documents_search"]}`.
- `aliases` gives an agent more names for messages and keys: `{"alex": "writer"}`.

`collar doctor` lists grants for folders or services that `collar.json` does not have.
