# Docking Collar

[Docking Collar](https://github.com/ReticleWorks/docking-collar) is a standalone
Go server for the Model Context Protocol (MCP) built around one idea: **bring
agents to your work, rather than moving your work into each agent.** Your files,
tools, and shared context stay where they live, and each MCP client docks in
under a local policy that controls exactly what it can read, write, or call. You
can connect local folders, HTTP services, remote MCP tools, and a message
store—and the local quick start needs no accounts or hosted services.

## Try it on Linux

Use Go 1.26 or newer and a non-root account. The initial build downloads
public Go modules. Run these commands from the repository root.

```sh
cd go-connector
CGO_ENABLED=0 go build -o collar ./cmd/collar
demo=$(mktemp -d)
./collar init "$demo/local"
cfg="$demo/local/collar.json"
./collar doctor --config "$cfg"
./collar call --config "$cfg" documents_read '{"path":"welcome.txt"}'
```

Doctor should print
`{"authorized_read":true,"read_recovered":true,"scope_refused":true}`.
It reads a welcome file, tries an unconfigured folder, then repeats the
first read. Look for “Docking Collar is serving this local document.” in
the last command’s output. Keep the untrusted content markers when passing
results to a model.

## Connect a client

Keep the same shell open. Preview the entry for your client and review the
absolute paths before adding it to your settings.

```sh
./collar configure --client vscode --config "$cfg" --preview
./collar configure --client claude --config "$cfg" --preview
./collar configure --client codex --config "$cfg" --preview
```

Each client starts `collar serve --stdio --config PATH`. Ask it to read
`welcome.txt` in `documents`. These previews leave your settings unchanged.
The demo directory is temporary. For a lasting setup, initialize a new,
private directory outside your checkout and regenerate the preview.

Only one writer process can hold the receipt store at a time. Choose one
stdio client, or share one HTTP listener across multiple clients. Stop the
stdio client before using a local writer command or starting the listener.
While the listener runs, use the HTTP option below for writer commands.

The generated configuration selects the writer. It can modify `workspace`
and read `documents`. To try the reader, copy
[config.example.json](config.example.json) alongside the generated policy.

```sh
cp ../config.example.json "$demo/local/reader.json"
./collar doctor --config "$demo/local/reader.json"
./collar list --config "$demo/local/reader.json"
```

The example selects the reader’s key and exposes only the read-only documents
folder. Keep keys, receipts and policy outside all shared folders. Anyone who
can run the client with access to a key can use that key's grants.

## Explore the interface

```sh
./collar describe --config "$cfg" documents_read
./collar functions --config "$cfg"
./collar invoke --config "$cfg" fs_read '{"track":"documents","path":"welcome.txt"}'
./collar list --compact --config "$cfg"
```

For a loopback HTTP client, start the following listener in the current shell.
In a second terminal, set `cfg` to the full path printed by `init` and change
to the same `go-connector` directory. Stop it with Ctrl-C.

```sh
./collar serve --http 127.0.0.1:8787 --config "$cfg"
```

Add `--http http://127.0.0.1:8787/connector/mcp` to the doctor command
to check the listener. Keep it on loopback. See [architecture](ARCHITECTURE.md)
for the trust boundaries and [contributing](CONTRIBUTING.md) for tests.

## Acknowledgments

Thank you to the maintainers of the [Model Context Protocol](https://modelcontextprotocol.io/),
[Go](https://go.dev/), [NATS JetStream](https://nats.io/) and the libraries
listed in [go.mod](go.mod).

## License

Built by Reticle Works. Docking Collar is available under the
[MIT License](LICENSE) (`Copyright (c) 2026 Reticle Works`). See the
[third-party notices](THIRD_PARTY_NOTICES.md) for dependency and Unicode terms.
