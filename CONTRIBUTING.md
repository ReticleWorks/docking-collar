# Contributing

You need Go 1.26 or newer, on Linux or macOS. The message tests also need
[nats-server](https://github.com/nats-io/nats-server/releases) on your `PATH`.
They are skipped without it. CI uses version 2.15.4.

```sh
go mod verify
gofmt -l .
go vet ./...
go build ./cmd/collar
REQUIRE_NATS=1 go test -race ./...
```

`REQUIRE_NATS=1` makes the message tests fail, not skip, when `nats-server` is
missing. The tests start their own servers on loopback and use temporary folders. No
account is needed. One test waits 45 seconds on purpose.

Every pull request runs these commands on Linux and macOS, and also runs the quick
start from the README, a check for unreachable code and a secret scan.

- Add a test that runs the real command or server, as the tests in
  [internal/collar](internal/collar) do. Cover the refused case as well.
- Update the page in [docs](docs) that describes what you changed, and add a line to
  [CHANGELOG.md](CHANGELOG.md).
- Keep keys, receipts, client settings and real data out of commits.

To report a vulnerability, see [SECURITY.md](SECURITY.md).
