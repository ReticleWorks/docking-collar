# How a call reaches a file

Docking Collar’s only executable is [cmd/collar](go-connector/cmd/collar). Its
[application](go-connector/internal/collar/server.go) loads one configuration
and registers tools for the selected folders and services.

1. **Transport.** An MCP client launches the process over stdio or connects
   to its loopback HTTP endpoint. Stdio uses the configured local key.
   HTTP callers supply their own bearer. Configuration paths resolve relative
   to the configuration file.
2. **Identity.** The authority package matches a key digest to an active
   policy row. A row lists readable tracks and write grants. Replace the
   policy file atomically when changing access. Restart after editing the
   server configuration.
3. **Dispatch.** The MCP layer resolves compact calls to their underlying
   tool names. The registered handler checks the current grant. A call to
   `documents_read` resolves the path inside the configured documents root.
   A read-only track blocks changes even if a row allows writes elsewhere.
4. **Result.** The server checks access again and labels external content.
   A changed grant can withhold a response after an operation has started.
   For writes, keep the same operation ID and inspect
   `connector_action_receipts` before retrying. Receipts belong to the
   writer. Each local audit directory holds up to 10,000 actions. A full
   directory prevents new writes.

## Optional services

- `http_services` accepts **read-only** JSON catalogs. The server rejects
  write catalogs at startup. Treat catalogs as trusted configuration.
  Review each endpoint and use read-only credentials. Setting a row's
  `tools` replaces its full tool allowlist, including file tools. Omit it
  to use the row's normal grants. Unknown policy fields prevent startup.
- `mcp_services` lists remote servers and explicitly declared read tools.
  Use HTTPS, closed input schemas and a separate service identity with
  minimal grants. Keep secret values out of JSON. Use a reference such as
  `env:EXAMPLE_SERVICE_BEARER`. Only point the server at services you trust.
- `messaging.nats_url` selects a JetStream server. For a dedicated local
  instance, set `messaging.provision` to true to create streams. Grant
  `messages` only to participating rows. A stable request key identifies a
  retried send. Address recipients by mailbox name or publish to a topic.
  Read topic notices with `agent_message_inbox` or `agent_message_wait`.
  Send the returned `ack_id` values as the `notice_ack` array on the next
  read from the same mailbox. Unconfirmed notices can appear again.
  Session routing, external issue tracking and approval services are unavailable.

A file read returns the marked text as `structuredContent.result`. For custom
tracks, a policy row can exclude a file or subtree with `"exclude_paths": ["notes/private"]`.
A local refusal reports `CALL_REFUSED`. A failed service read can return
`UPSTREAM_READ_FAILED` with unknown dispatch status. Check the service and
the caller's grants before making a new request.

## Try a local HTTP catalog

[The example catalog](catalog.example.json) describes a GET request to
`http://127.0.0.1:9090/record`. Run a local JSON service there or change
the origin to your own test port. Copy the catalog beside `collar.json`.
Set `"http_services": ["catalog.example.json"]` in that configuration and
add `"services": ["fixturehttp"]` to the writer row under `agents` in
`policy.json`. Keep the other generated fields. Restart the server and run
`./collar call --config "$cfg" fixture_http_read '{}'` with the applicable
transport. The server expects a JSON object such as `{"title":"Local record"}`.
For string arguments set a positive `maxLength` in each property schema.

The [integration examples](go-connector/internal/collar/integration_test.go)
show temporary catalogs, policy edits, refusal and recovery, and a message
surviving a restart. The local file demo works without these services.
