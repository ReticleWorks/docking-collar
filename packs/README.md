# Packs

A pack connects one service, or sets up one way of working. It is a few JSON files: what to
connect, and who may do what. Take one, and change it as you like.

```sh
packs/install.sh github my-collar
```

This creates `my-collar` if it is missing, adds the service, and lets the agent `writer` read
from it. Run it again with another pack to add more. **Writes stay off until you add one line
to `policy.json`**, and an operation that deletes, merges, can approve, or publishes a post
must be allowed by its own name. You need `collar` v0.2.0 or newer, `jq` and `openssl`.

## What the status means

- **Live-Verified**: in December 2026 we sent every read of the pack to the real service,
  without an account, and got a good answer. A small script sent the requests from the
  catalog, not `collar` itself.
- **Schema-Checked**: we compared every request with the API description that the vendor
  publishes. We have not used the pack with a real account. Zotero publishes no such file,
  and the one for Grafana leaves out the alert list and the three query tools. There we went
  by the written documentation.

The Semantic Scholar search was refused because too many people share the access without a key.

**No write of any pack has been run against a real service.** Try yours on a test project first.

## Read and write

| Pack | For | Status |
| --- | --- | --- |
| [asana](asana) | Projects, tasks, comments | Schema-Checked |
| [github](github) | Issues, pull requests, reviews, Actions | Schema-Checked, public reads Live-Verified |
| [gitlab](gitlab) | Issues, merge requests, pipelines | Schema-Checked, public reads Live-Verified |
| [grafana](grafana) | Dashboards, alerts, annotations, metrics, logs | Schema-Checked, some reads Live-Verified |
| [jira](jira) | Search, issues, comments, status changes | Schema-Checked, some reads Live-Verified |
| [linear](linear) | Issues, comments, teams | Schema-Checked |
| [notion](notion) | Pages, data sources, comments | Schema-Checked |
| [obsidian](obsidian) | Your vault as a folder, with safe places to write | Schema-Checked |
| [sentry](sentry) | Errors: read, resolve, assign | Schema-Checked |
| [x](x) | Search, posts, posting. Paid API | Schema-Checked |
| [zotero](zotero) | Library items, collections, notes | Schema-Checked, reads Live-Verified |

## Read only

These services offer nothing to change, or nothing that belongs here.

| Pack | For | Status |
| --- | --- | --- |
| [docs-mcp](docs-mcp) | DeepWiki and Microsoft Learn | Live-Verified |
| [hackernews](hackernews) | Stories, comments, search | Live-Verified |
| [openalex](openalex) | Scholarly works and citations | Live-Verified |
| [openrouter-models](openrouter-models) | AI models and prices | Live-Verified |
| [package-intel](package-intel) | Licenses and vulnerabilities | Live-Verified |
| [scholarly](scholarly) | Crossref citation details | Live-Verified |
| [semantic-scholar](semantic-scholar) | Papers and who cites them | 4 of 5 reads Live-Verified |
| [wikipedia](wikipedia) | Articles as plain text | Live-Verified |

## Ways of working

These use folders and messages on your own computer, and no outside service. "Schema-Checked"
means here that the configuration and the policy follow the rules of `collar` v0.2.0.

| Pack | For | Status |
| --- | --- | --- |
| [agent-team](agent-team) | Two agents that send each other work | Schema-Checked |
| [docs-output](docs-output) | Read documents, write to one folder | Schema-Checked |
| [research-workflows](research-workflows) | Coordinator, researcher and reviewer, with sources on record | Schema-Checked |
| [research-workspace](research-workspace) | Sources, notes and drafts | Schema-Checked |
| [shared-memory](shared-memory) | Notes that every agent can read | Schema-Checked |

## How tokens are kept

`install.sh` makes an empty private file, such as `my-collar/keys/github.key`, and points the
catalog at it. Paste the token there. It never goes into a catalog, a client or a prompt, and
`collar` removes it from every result. If you prefer an environment variable, set
`"credential": {"ref": "env:GITHUB_TOKEN"}` in the catalog. A client that starts `collar`
itself usually does not pass your shell's variables on.

Give a token only the rights that you need. The policy limits what an agent can do through
`collar`, and the token limits what `collar` can do.

## Add a pack to another agent, or by hand

`packs/install.sh github my-collar reviewer` gives the grants to an agent named `reviewer`,
and creates it with a key if it is new.

`install.sh` keeps what is yours. If one of your catalogs already connects the service, it uses
that one. If you have another folder with the name that a pack uses, it stops before it would
give an agent new access to that folder, and names it.

By hand it is three steps: copy the `.catalog.json` file next to `collar.json`, add its name to
`http_services` there, and add the lines of the pack's `policy.json` to your agent. Then
restart the server.

## What a pack contains

| File | Content |
| --- | --- |
| `config.json` | What to add to `collar.json` |
| `policy.json` | What to add to `policy.json` |
| `*.catalog.json` | The operations of a service. [Catalogs](../docs/catalogs.md) explains every field |
| `README.md` | Setup, operations and limits |

A new pack is welcome if it covers everyday work in about 25 operations or fewer, marks each
one as `read`, `write` or `destructive`, and comes with one example call for each operation in
[testdata/calls.json](testdata/calls.json). The tests load every pack and check each request
and each grant.
