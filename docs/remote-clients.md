# Remote clients: web and cloud agents

By default the HTTP server accepts connections only from your own computer. A client
that runs elsewhere, such as Claude.ai or a cloud agent, needs an HTTPS address that
leads to it. Put a proxy or a tunnel in front, and leave `collar` on loopback.

```text
Claude.ai ── HTTPS ── proxy or tunnel ── 127.0.0.1:8787 ── collar
```

## Set it up

1. **Make a key for the client** and put its digest in `policy.json` with
   `"network": "public"`. [Policy](policy.md#keys) has the commands. A `loopback` key never
   works through a proxy. Use a separate agent with only the grants this client needs.
2. **Name the public host** in `collar.json`:

   ```json
   "allowed_hosts": ["collar.example.com"]
   ```

3. **Start the server:** `collar serve --http 127.0.0.1:8787`
4. **Start the proxy or tunnel.** With [Caddy](https://caddyserver.com/), which gets the
   certificate itself:

   ```text
   collar.example.com {
     @collar path /connector/mcp /transfers/*
     handle @collar {
       reverse_proxy 127.0.0.1:8787
     }
     respond 404
   }
   ```

5. **Check it** from another computer, with the key in a private file:

   ```sh
   collar doctor --config collar.json --http https://collar.example.com/connector/mcp --token-file keys/cloud.token
   ```

6. **Connect the client** to `https://collar.example.com/connector/mcp` with the header
   `Authorization: Bearer KEY`.

Other ways to get an HTTPS address:

- **Tailscale Funnel** keeps the public host name. Put your `….ts.net` name in
  `allowed_hosts`.
- **Cloudflare Tunnel** also keeps it, unless you set `httpHostHeader`.
- **nginx** needs `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` and
  `proxy_set_header Host $host;`.

Your proxy must send `X-Forwarded-For`, `Forwarded` or another usual proxy header, or
keep the public `Host`. Without all of these, `collar` cannot tell a proxied request from
a local one, and would accept a `loopback` key through the proxy.

## Log in with OAuth

Some web clients cannot send a key that you choose. For them, `collar` can act as a small
OAuth 2.1 server: the client opens an approval page in your browser, you enter a secret and
pick an agent, and the client gets a token for that agent. This is off until you enable it.

1. **Make the approval secret.** It needs at least 32 characters, so make a random one.

   ```sh
   umask 077
   openssl rand -hex 32 > keys/approval.key
   ```

2. **Enable the login** in `collar.json`, beside `allowed_hosts`:

   ```json
   "oauth": {
     "enabled": true,
     "issuer": "https://collar.example.com",
     "approval_secret_ref": "file:/home/me/my-collar/keys/approval.key",
     "agents": ["web"],
     "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]
   }
   ```

3. **Forward its paths** in the proxy: `/oauth/*` and `/.well-known/oauth-*`, beside
   `/connector/mcp` and `/transfers/*`.
4. **Add the server to the client** as `https://collar.example.com/connector/mcp`, and choose
   OAuth if it asks. Your browser shows the approval page.

| Field | Meaning |
| --- | --- |
| `issuer` | The public address, without a path. Its host must be in `allowed_hosts`. |
| `approval_secret_ref` | Where to read the secret that approves a login. See [secrets](configuration.md#secrets). |
| `agents` | The agents you can pick. Each needs a row in the policy, but no key. |
| `redirect_uris` | The exact callback addresses of the clients, at most 10. |
| `token_seconds` | How long a login lasts. The default is 43200, 12 hours. The most is 2592000, 30 days. |

Callback addresses, as each product documents them in December 2026:

- Claude.ai: `https://claude.ai/api/mcp/auth_callback`
- ChatGPT: `https://chatgpt.com/connector_platform_oauth_redirect`. The settings of the
  connector show the address it uses.

What it does and does not do:

- A client registers itself, but only with an address in `redirect_uris`. PKCE with S256 is
  required. A code works once, for 60 seconds. If it is
  used again, the token it gave ends.
- A token is a random key for one agent and holds no grant. The policy decides on every
  call, so revoking the agent stops its tokens at once. A client can also revoke its own.
- Tokens live in memory only. After a restart, or when a token expires, you approve again.
  There are no refresh tokens.
- Every address must use HTTPS, except on loopback.

Approve only a login that you started yourself. Anyone who knows the approval secret can
become any agent in `agents`, so give those agents narrow grants.

## Tool approvals

Every tool lists `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`,
even when false. This lets a hosted OAuth client distinguish a read or an additive
create from an overwrite, update or delete. The client decides when to ask for
approval. The server still checks the policy on every call.

After a release, run [`collar doctor --mcp`](cli.md#collar-doctor) against the HTTPS
address. Then try a permitted read and, if granted, create a test item. Reload the
web app and check that both permission choices persist before disconnecting a
working app.

## Which clients can connect

A client must support remote MCP servers over Streamable HTTP, and either let you set the
`Authorization` header or log in with OAuth.

| Client | How |
| --- | --- |
| Claude.ai | A custom connector, with OAuth or with a bearer in the authorization header |
| Devin (cloud) | An MCP server with the HTTP transport and an `Authorization` header |
| Claude Code, Codex, VS Code, Gemini CLI on another computer | The URL and the bearer in the client's MCP settings |
| ChatGPT | OAuth. Or OpenAI's Secure MCP Tunnel, which can start `collar serve --stdio` |
| Codex (cloud) | Uses the connections of the ChatGPT account, so the ChatGPT row applies |
| Other web clients, such as Gemini | OAuth, if the client registers itself and uses PKCE. Add its callback address |

This table comes from the documentation of each product as of December 2026. The
products change often, and we have not tested each one.

## Browser apps

A web page that calls the server from the browser sends an `Origin` header. Add the exact
origin to `allowed_origins`, for example `"https://app.example.com"`. Every other origin is
refused. Clients that call from their own servers, such as Claude.ai, send none.

## Listen on the network directly

If the proxy runs on another computer or in another container, `collar` has to listen on
an address it can reach:

```sh
collar serve --http 0.0.0.0:8787 --allow-remote
```

This starts only when `allowed_hosts` is set, and the policy has an active `public` key or
`oauth` is enabled.
Every request needs a key in any case. The listener has no TLS, so let only the proxy
reach the port.

## Limits

An MCP request can be 1 MiB and a call can last 60 seconds. [Transfer links](transfers.md)
have their own limits. The server keeps no MCP
session, so a proxy can restart at any time. It does not limit the request rate. Do that
in the proxy if the address is public.
