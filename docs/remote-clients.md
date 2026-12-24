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
     handle /connector/mcp {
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

## Which clients can connect

A client must support remote MCP servers over Streamable HTTP and let you set the
`Authorization` header.

| Client | How |
| --- | --- |
| Claude.ai | A custom connector with a bearer in the authorization header |
| Devin (cloud) | An MCP server with the HTTP transport and an `Authorization` header |
| Claude Code, Codex, VS Code, Gemini CLI on another computer | The URL and the bearer in the client's MCP settings |
| ChatGPT | Cannot send a bearer that you choose. Use OpenAI's Secure MCP Tunnel, which can start `collar serve --stdio`, or put an OAuth gateway in front |
| Codex (cloud) | Uses the connections of the ChatGPT account, so the ChatGPT row applies |

This table comes from the documentation of each product as of December 2026. The
products change often, and we have not tested each one. Docking Collar has no OAuth
server of its own.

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

This starts only when `allowed_hosts` is set and the policy has an active `public` key.
Every request needs a key in any case. The listener has no TLS, so let only the proxy
reach the port.

## Limits

A request body can be 1 MiB and a call can last 60 seconds. The server keeps no MCP
session, so a proxy can restart at any time. It does not limit the request rate. Do that
in the proxy if the address is public.
