# Command line

Run `collar COMMAND --help` for the options of a command. Options go before other
arguments. A failed command, or a tool call that is refused, exits with status 1.

| Command | Use |
| --- | --- |
| `collar init DIRECTORY` | Creates a new folder with a configuration, a policy, two agents and two shared folders. |
| `collar serve --stdio` | Serves one client that starts this command. |
| `collar serve --http ADDRESS` | Serves many clients, for example on `127.0.0.1:8787`. |
| `collar configure` | Adds Docking Collar to a client. See below. |
| `collar doctor` | Checks the configuration with real calls and lists problems. |
| `collar list` | Prints the tools of the agent, with their schemas. |
| `collar describe TOOL` | Prints one tool. |
| `collar call TOOL [JSON]` | Calls a tool. `collar invoke` is the same. |
| `collar functions` | Prints the tools as function definitions for a model API. |
| `collar version` | Prints the version. |

Common options:

| Option | Meaning |
| --- | --- |
| `--config FILE` | The default is `collar.json` in the current folder. |
| `--token-file FILE` | Act as the agent with this key. Without it, `COLLAR_BEARER` is used, and then `bearer_file`. |
| `--http URL` | Use a running server. Plain HTTP works only for this computer. |
| `--compact` | Offer one tool for each group. See below. |

## Several processes at once

Servers, stdio clients and commands can all run at the same time with one configuration.
Each takes a short lock while it saves a receipt or writes to a folder. If another process
holds a lock for too long, the call fails with `CALL_RETRY` and changes nothing.

`doctor`, `list`, `describe` and `functions` never write.
[File transfer links](transfers.md) come only from a server over HTTP, so `call` needs
`--http URL` for them.

## collar doctor

By default, `doctor` reads each folder, tries an unknown folder and reads again.
Use `--track documents --path welcome.txt` to check one file.

When connecting a client or after a release, check the running server instead:

```sh
collar doctor --mcp --config my-collar/collar.json --http http://127.0.0.1:8787/connector/mcp --token-file my-collar/keys/reader.token
```

This checks that the server accepts the key, identifies the agent and lists at least
one tool with all four MCP hints on every entry. It calls `describe_tool` to read the
schema of `connector_capabilities` when listed. Otherwise the report says `"read":"skipped"`.
`collar doctor --mcp --compact` checks authentication, `tools/list` and all four
annotation keys on each router. It reports `"read":"skipped"` because the compact
catalog omits `describe_tool`. A failure names the check and exits with status 1.
The report leaves out keys, grants and tool results.

## collar configure

```sh
collar configure --client claude --preview
collar configure --client claude --file /path/to/project/.mcp.json --apply
collar configure --client claude --file /path/to/project/.mcp.json --remove
```

| `--client` | `--file` |
| --- | --- |
| `claude` | `.mcp.json` in a project, or `~/.claude.json` for all projects |
| `codex` | `~/.codex/config.toml` |
| `vscode` | `.mcp.json` in a workspace, or `~/.copilot/mcp-config.json` |

`--apply` keeps every other entry and saves the old file beside the new one as
`.collar-backup-…`. It creates the file if it does not exist, but not its folder. If an
entry named `docking_collar` with other settings exists, it stops, and you decide.
`--remove` removes only the entry that `--apply` wrote with the same options.

The entry holds the full paths of the `collar` program and of `collar.json`. Apply it
again after you move either.

With `--http URL`, the entry connects to a running server and reads the key from the
variable `COLLAR_BEARER`. Set that variable where the client starts. The key itself is
never written to the file.

## Fewer tools

Some clients work better with a short tool list.

- **Compact mode** offers one tool for each group: `files_call`, `messaging_call`,
  `services_call` and `core_call`. Each takes the `name` of a tool and its `arguments`.
  Use `--compact`. An HTTP client can choose with the header `X-Agent-Discovery: compact`.
- **Profiles** limit an HTTP session with the header `X-Agent-Profile`: `files`,
  `messaging`, or `core` for both. Join several with commas. A profile never adds a grant.

## Errors in a tool result

| Code | Meaning |
| --- | --- |
| `CALL_REFUSED` | Nothing ran. The message names the missing grant or the wrong argument. |
| `CALL_RETRY` | Nothing ran. Try again later. |
| `CALL_FAILED` | The tool failed. `certainty` says whether something may have happened. |
| `SERVICE_REFUSED` | The service rejected the write. |
| `UPSTREAM_READ_FAILED` | A service could not be read. |
| `OUTCOME_UNKNOWN` | A write may have happened. Check before you retry. |
