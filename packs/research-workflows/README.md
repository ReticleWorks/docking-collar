# Research workflow

Three agents produce a report whose claims can be traced to their sources. There is no
workflow engine and no extra program: the steps are messages, the results are files, and the
policy keeps each role in its own folder.

```text
             request                      request
coordinator ─────────▶ researcher    coordinator ─────────▶ reviewer
     ▲                     │              ▲                     │
     └───── done ──────────┘              └── done / rejected ──┘
 writes runs/          writes findings/                    writes reviews/
```

| Role | Reads | Writes | Job |
| --- | --- | --- | --- |
| `coordinator` | everything | `runs` | Keeps the manifest, asks for work, writes the report |
| `researcher` | everything | `findings` | Collects sources, with a quote for each finding |
| `reviewer` | everything | `reviews` | Checks each claim against its source, and accepts or rejects |

Your own material goes into `sources`, which no agent can change.

## Set up

You need [nats-server](https://github.com/nats-io/nats-server/releases) 2.12 or newer.

```sh
packs/install.sh research-workflows my-collar
for role in researcher reviewer; do    # one finds sources, the other opens them again
  packs/install.sh openalex  my-collar $role
  packs/install.sh wikipedia my-collar $role
done
nats-server -js -a 127.0.0.1 -p 4222 -sd ./nats-data    # in its own terminal
collar serve --config my-collar/collar.json --http 127.0.0.1:8787
```

Connect three clients to `http://127.0.0.1:8787/connector/mcp`, each with its own key:
`keys/coordinator.token`, `keys/researcher.token` and `keys/reviewer.token`.
[Connecting agents](../../docs/connecting-agents.md) has the entry for your client. Give each
one its part of [ROLES.md](ROLES.md) as instructions, and tell the coordinator:

> Start a run on this question: how much do heat pumps cut household gas use?

## One run

1. The coordinator creates `runs/<run-id>/manifest.json` with the question, and sends the
   researcher a request.
2. The researcher writes `findings/<run-id>/sources.json` and `findings.md`, then answers `done`.
3. The coordinator copies the sources into the manifest, writes `runs/<run-id>/report.md`,
   lists each claim with its source IDs, and asks the reviewer.
4. The reviewer opens the sources, writes `reviews/<run-id>/review-1.md`, and answers `done` to
   accept or `rejected` with what is wrong.
5. The coordinator records the verdict in the manifest. After a rejection it corrects the
   report and asks again.

[manifest.example.json](manifest.example.json) shows a finished run. Each source has where it
came from, when, through which tool, and the quote that was used. Each claim names its sources.

## What is enforced, and what is not

- **Enforced by the policy:** each role writes only to its own folder. The reviewer cannot
  touch the report, and the researcher cannot change the manifest or the review.
- **Enforced by the server:** the manifest has one writer. With `expected_sha256`, a write over
  a newer version is refused. Each write leaves a receipt.
- **Up to the agents:** that quotes are real and claims follow from them. That is why there is a
  reviewer. Use a different model for it if you can, and read the report yourself.
- An agent sees a request only when it waits for one. Nothing starts a client on its own.
