# Contributing

Use Linux and an unprivileged account. Run the following commands from the
repository root. Go 1.26 or newer builds Docking Collar. The messaging tests
also need a JetStream-capable `nats-server` on PATH. Version 2.15.4 works.
Building that server from source requires Go 1.27 or automatic toolchain
selection.

```sh
cd go-connector
export CGO_ENABLED=0
go mod verify
go build -o collar ./cmd/collar
REQUIRE_NATS=1 go test -count=1 ./internal/collar ./internal/transport/natsclient ./internal/tools/msgengine ./internal/adapters/remotemcp ./internal/adapters/specengine ./internal/mcp
```

For a quick check without NATS, run
`go test -count=1 ./internal/collar -run TestCollarStdioAndHTTPRefusalAndRecovery`.
The complete command above starts temporary loopback services and fails if
the messaging server is missing. Tests use disposable files and synthetic
identities. No external service account is needed.

Keep changes focused and run gofmt on edited Go files. Include a reproducible
integration example for behavior changes, including how a denied call recovers.
Check the [quick start](README.md) from a fresh directory. Keep local state,
client settings, access keys, receipts and real customer data out of patches.
