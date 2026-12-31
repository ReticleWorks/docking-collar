# Catalogs: connect a service

There are two ways to bring in a service. For an HTTP API that speaks JSON, write a
catalog. For a service that already has an MCP server, [declare its tools](#mcp-services).
Either way, you connect it once and every agent you grant it to can use it.

## HTTP services

A catalog describes one service and the operations you want from it. This one reads
and changes tasks in an imaginary task tracker:

```json
{
  "provider": {
    "id": "tasks",
    "origin": "https://api.tasks.example",
    "credential": {"ref": "file:/home/me/my-collar/keys/tasks.key"},
    "credential_header": "Authorization",
    "credential_prefix": "Bearer ",
    "bounds": {
      "timeout_ms": 10000,
      "request_bytes": 65536,
      "response_bytes": 1048576,
      "pages": 1,
      "requests_per_minute": 60
    }
  },
  "routes": [
    {
      "name": "tasks_get_task",
      "operation": "get_task",
      "description": "Read one task.",
      "effect": "read",
      "method": "GET",
      "path": "/v1/tasks/{id}",
      "input_schema": {
        "type": "object",
        "properties": {"id": {"type": "string", "maxLength": 64}},
        "required": ["id"],
        "additionalProperties": false
      }
    },
    {
      "name": "tasks_create_task",
      "operation": "create_task",
      "description": "Create a task.",
      "effect": "write",
      "method": "POST",
      "path": "/v1/tasks",
      "body": {"title": "title"},
      "input_schema": {
        "type": "object",
        "properties": {"title": {"type": "string", "maxLength": 200}},
        "required": ["title"],
        "additionalProperties": false
      }
    },
    {
      "name": "tasks_delete_task",
      "operation": "delete_task",
      "description": "Delete a task for good.",
      "effect": "destructive",
      "method": "DELETE",
      "path": "/v1/tasks/{id}",
      "input_schema": {
        "type": "object",
        "properties": {"id": {"type": "string", "maxLength": 64}},
        "required": ["id"],
        "additionalProperties": false
      }
    }
  ]
}
```

1. Save it beside `collar.json`, for example as `tasks.json`.
2. Add it: `"http_services": ["tasks.json"]`.
3. Grant it in `policy.json`: `"services": ["tasks"]`, and for the write
   `"service_writes": ["tasks/create_task"]`.
4. Restart the server, and call `collar list` to see the new tools.

[catalog.example.json](../catalog.example.json) works without an account.

### Try it with a local file

```sh
mkdir site && echo '{"title":"Local record"}' > site/record.json
python3 -m http.server 9090 --bind 127.0.0.1 --directory site
```

Use `"origin": "http://127.0.0.1:9090"`, `"allow_http": true`, `"public": true` instead
of the credential fields, and a route with the path `/record.json` and no properties.

### Provider fields

| Field | Meaning |
| --- | --- |
| `id` | The name of the service in the policy. |
| `origin` | Scheme and host, such as `https://api.example.com`. Every request goes there, and a redirect is an error. |
| `credential` | `{"ref": "env:NAME"}` or `{"ref": "file:/path"}`. See [secrets](configuration.md#secrets). |
| `credential_header` | `Authorization` or `X-Api-Key`. |
| `credential_prefix` | `"Bearer "` or empty. |
| `public` | `true` for a service without a credential. |
| `static_headers` | Fixed headers: `Accept`, `Accept-Language`, `User-Agent`, and names that end in `-Version`, such as `Notion-Version`. Other headers are refused, so a key cannot end up here. |
| `allow_http` | `true` permits plain HTTP to this computer. It cannot be combined with a credential. |
| `allow_private` | `true` permits an address on a private network. |
| `bounds` | All five are required. `pages` limits pagination. `response_bytes` is at most 16777216 (16 MiB). |

A name that resolves to a private, loopback or link-local address is refused when the
connection is made. `allow_private` lifts that for private and loopback addresses.
Link-local addresses, which cloud metadata services use, are always refused.

### Route fields

| Field | Meaning |
| --- | --- |
| `name` | The tool name. Start it with the service, so that names do not collide. |
| `aliases` | More names for the same tool. |
| `operation` | The name used in `service_writes`. Each route of a service needs its own. |
| `description` | What the agent reads. Say when to use the tool. |
| `effect` | `read`, `write` or `destructive`. |
| `method`, `path` | `{name}` in the path takes a required string argument and fills one whole segment. A path can end in `/`. |
| `query`, `body` | Maps a request field to an argument: `{"per_page": "limit"}`. A list becomes a comma-separated query value. |
| `body_root` | Puts the body fields inside one object with this name. |
| `raw_body` | Sends one string argument as the whole body. |
| `headers` | Maps `If-Match` or `If-None-Match` to a string argument. |
| `graphql` | One named query or mutation, sent with `POST`. `body` maps its variables. |
| `pagination` | `offset` follows `next_page.offset` and joins the `data` lists. |
| `fanout` | Repeats a GET for each value of a list argument: `{"source": "ids", "parameter": "id", "max_items": 20}`. `csv` splits a string, and `join` joins text results. |
| `profiles` | Offers the tool only in these [profiles](cli.md#fewer-tools). `full` is a session without one. |

A `read` uses `GET`, or `POST` with a GraphQL query. A `write` uses `POST`, `PUT` or
`PATCH`. A `DELETE` must be `destructive`. Mark any other route that loses data as
`destructive` too: the server cannot know.

For MCP hints, a `write` whose operation starts with the word `create`, `add` or
`append` (for example `create_task`) is additive. Other writes and all `destructive`
routes carry `destructiveHint: true`. This does not change the grants they need.

`input_schema` is a small part of JSON Schema, and every value needs a limit:
`maxLength` for a string, `minimum` and `maximum` for a number, `maxItems` for a list.
Objects need `"additionalProperties": false`, or `maxProperties`. A value can also have
`enum`, `pattern`, `anyOf` and `default`.

### What a write returns

The agent gets `{"action_id": …, "result": …}`.

- If the service replies with a 4xx status, the receipt says `REFUSED`.
- If it does not answer, or replies with a 5xx status or a redirect, nobody knows
  whether the write happened. The agent gets `OUTCOME_UNKNOWN`, and the receipt says
  `UNKNOWN`. The request is never sent again on its own.

## MCP services

```json
"mcp_services": [
  {
    "name": "docs",
    "url": "https://mcp.example.com/mcp",
    "token_ref": "env:DOCS_TOKEN",
    "tools": {
      "search": {
        "description": "Search the product documentation.",
        "input_schema": {
          "type": "object",
          "properties": {"query": {"type": "string", "maxLength": 500}},
          "required": ["query"],
          "additionalProperties": false
        }
      }
    }
  }
]
```

The agent sees `svc_docs_search` once the policy lists `docs` in its `services`. Only
the tools you declare are offered, with your description and schema, so a change on the
remote server cannot add a tool.

- `name` is 2 to 40 lowercase letters or digits.
- `url` is the full Streamable HTTP endpoint. Plain HTTP works only for this computer,
  and only without `token_ref`.
- `token_ref` is sent as a bearer. Leave it out for a public server. Servers that need
  an interactive OAuth login are not supported.
- `allow_private` works as for a catalog.

**Declare only tools that read.** An MCP server does not reliably say which of its tools
change data, so these tools have no write grant and no receipt. Use a catalog for writes.
