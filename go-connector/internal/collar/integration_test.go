package collar_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/collar"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient/natstest"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var out, diagnostics bytes.Buffer
	err := collar.Run(ctx, args, strings.NewReader(""), &out, &diagnostics)
	return out.String(), errors.Join(err, ctx.Err())
}

func requireRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := run(t, args...)
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", args[0], err, out)
	}
	return out
}

func setup(t *testing.T) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "collar")
	requireRun(t, "init", dir)
	return dir, filepath.Join(dir, "collar.json")
}

func changeConfig(t *testing.T, path string, update func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	update(object)
	raw, err = json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func startHTTP(t *testing.T, config string) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	reader, diagnostics := io.Pipe()
	stopped := make(chan struct{})
	var serveErr error
	go func() {
		defer close(stopped)
		serveErr = collar.Run(ctx, []string{"serve", "--config", config, "--http", "127.0.0.1:0"},
			strings.NewReader(""), io.Discard, diagnostics)
		_ = diagnostics.CloseWithError(serveErr)
	}()
	stop := func() {
		cancel()
		_ = reader.Close()
		select {
		case <-stopped:
			if serveErr != nil {
				t.Errorf("HTTP server exit: %v", serveErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("HTTP server did not stop")
		}
	}
	t.Cleanup(stop)
	deadline := time.AfterFunc(10*time.Second, func() { _ = reader.Close() })
	address, err := bufio.NewReader(reader).ReadString('\n')
	deadline.Stop()
	if err != nil {
		t.Fatalf("HTTP server startup: %v", err)
	}
	return strings.TrimSpace(address), stop
}

func TestCollarStdioAndHTTPRefusalAndRecovery(t *testing.T) {
	dir, config := setup(t)
	changeConfig(t, config, func(doc map[string]any) {
		doc["tracks"].([]any)[0].(map[string]any)["protected_prefixes"] = []string{"hold"}
	})
	if result := requireRun(t, "doctor", "--config", config); !strings.Contains(result, `"read_recovered":true`) {
		t.Fatalf("stdio doctor did not confirm recovery: %s", result)
	}
	if result := requireRun(t, "functions", "--config", config); !strings.Contains(result, `"name":"documents_read"`) {
		t.Fatalf("local function catalogue did not expose the configured track: %s", result)
	}
	address, closeServer := startHTTP(t, config)
	if result := requireRun(t, "doctor", "--config", config, "--http", address); !strings.Contains(result, `"scope_refused":true`) {
		t.Fatalf("HTTP doctor did not confirm scope enforcement: %s", result)
	}
	for _, request := range []struct{ tool, args string }{
		{"fs_write", `{"track":"documents","path":"refused.txt","content":"denied"}`},
		{"workspace_write_file", `{"path":"hold/refused.txt","content":"denied"}`},
	} {
		out, err := run(t, "call", "--config", config, "--http", address, request.tool, request.args)
		if err == nil || !strings.Contains(out, "CALL_REFUSED") {
			t.Fatalf("%s expected a structured refusal: %v\n%s", request.tool, err, out)
		}
	}
	for _, path := range []string{"documents/refused.txt", "workspace/hold"} {
		if _, err := os.Stat(filepath.Join(dir, path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refused write had an effect: %s: %v", path, err)
		}
	}
	appendArgs := `{"path":"note.txt","content":"one line","operation_id":"fixture-append"}`
	first := requireRun(t, "call", "--config", config, "--http", address, "workspace_append_file", appendArgs)
	var result struct {
		StructuredContent struct {
			ActionID string `json:"action_id"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(first), &result); err != nil || result.StructuredContent.ActionID == "" {
		t.Fatalf("write did not return an action ID: %v\n%s", err, first)
	}
	closeServer()
	address, _ = startHTTP(t, config)
	retry := requireRun(t, "invoke", "--config", config, "--http", address, "workspace_append_file", appendArgs)
	if !strings.Contains(retry, result.StructuredContent.ActionID) || !strings.Contains(retry, "OBSERVED") {
		t.Fatalf("retry did not return the durable receipt: %s", retry)
	}
	file, err := os.ReadFile(filepath.Join(dir, "workspace", "note.txt"))
	if err != nil || strings.Count(string(file), "one line") != 1 {
		t.Fatalf("restart and retry did not preserve a single write: %v", err)
	}
	reader := filepath.Join(dir, "keys", "reader.token")
	receiptArgs := fmt.Sprintf(`{"action_id":%q}`, result.StructuredContent.ActionID)
	out := requireRun(t, "call", "--config", config, "--http", address, "--token-file", reader, "connector_action_receipts", receiptArgs)
	if strings.Contains(out, result.StructuredContent.ActionID) {
		t.Fatal("a second caller could see the writer's receipt")
	}
}

func TestCollarClientConfigRoundTrip(t *testing.T) {
	_, config := setup(t)
	for _, entry := range []struct{ name, file, initial string }{
		{"codex", "config.toml", "[mcp_servers.other]\ncommand = \"preserved\"\n"},
		{"claude", "claude.json", `{"mcpServers":{"other":{"command":"preserved"}}}`},
		{"vscode", "mcp.json", `{"servers":{"other":{"command":"preserved"}}}`},
	} {
		t.Run(entry.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), entry.file)
			if err := os.WriteFile(target, []byte(entry.initial), 0o600); err != nil {
				t.Fatal(err)
			}
			base := []string{"configure", "--client", entry.name, "--config", config, "--file", target}
			preview := requireRun(t, append(base, "--preview")...)
			if !strings.Contains(preview, "docking_collar") {
				t.Fatalf("preview did not include the entry: %s", preview)
			}
			before, _ := os.ReadFile(target)
			if string(before) != entry.initial {
				t.Fatal("preview edited the client configuration")
			}
			requireRun(t, append(base, "--apply")...)
			requireRun(t, append(base, "--apply")...)
			applied, err := os.ReadFile(target)
			if err != nil || strings.Count(string(applied), "docking_collar") != 1 || !strings.Contains(string(applied), "preserved") {
				t.Fatalf("apply did not retain the adjacent server: %v", err)
			}
			requireRun(t, append(base, "--remove")...)
			removed, err := os.ReadFile(target)
			if err != nil || strings.Contains(string(removed), "docking_collar") || !strings.Contains(string(removed), "preserved") {
				t.Fatalf("remove did not retain the adjacent server: %v", err)
			}
		})
	}
}

func TestCollarMailboxRestartsWithSingleDelivery(t *testing.T) {
	dir, config := setup(t)
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) {
		for _, row := range doc["agents"].(map[string]any) {
			row.(map[string]any)["messages"] = true
		}
	})
	port, store := natstest.FreePort(t), t.TempDir()
	nats := natstest.StartServer(t, port, store)
	changeConfig(t, config, func(doc map[string]any) {
		doc["messaging"] = map[string]any{"nats_url": fmt.Sprintf("nats://127.0.0.1:%d", port), "provision": true}
	})
	address, stop := startHTTP(t, config)
	args := `{"to":"reader","subject":"Fixture message","body":"Ask: review a document\nDone when: review is recorded","request_key":"fixture-restart"}`
	send := func(address string) string {
		return requireRun(t, "call", "--config", config, "--http", address, "agent_message_send", args)
	}
	if first := send(address); !strings.Contains(first, `"duplicate":false`) {
		t.Fatalf("first delivery not observed: %s", first)
	}
	listed := requireRun(t, "list", "--config", config, "--http", address)
	if !strings.Contains(listed, "agent_message_send") {
		t.Fatal("messaging not available")
	}
	for _, unsupported := range []string{"agent_session_", "agent_message_claim", "agent_message_digest", "agent_message_delta", "agent_message_doorbells", "agent_message_turn_receipt"} {
		if strings.Contains(listed, unsupported) {
			t.Fatalf("unavailable tool listed: %s", unsupported)
		}
	}
	bad := strings.Replace(args, "Fixture message", "", 1)
	out, err := run(t, "call", "--config", config, "--http", address, "agent_message_send", bad)
	if err == nil || !strings.Contains(out, "subject and body must be nonempty") {
		t.Fatalf("missing refusal reason: %v %s", err, out)
	}
	for _, failure := range []struct{ args, fragment string }{
		{strings.Replace(args, "reader", "nobody", 1), "unknown recipient"},
		{strings.Replace(args, "Fixture message", "Modified message", 1), "request_key"},
	} {
		out, err := run(t, "call", "--config", config, "--http", address, "agent_message_send", failure.args)
		if err == nil || !strings.Contains(out, failure.fragment) {
			t.Fatalf("missing refusal reason: %v %s", err, out)
		}
	}
	stop()
	nats()
	natstest.StartServer(t, port, store)
	address, _ = startHTTP(t, config)
	if retry := send(address); !strings.Contains(retry, `"duplicate":true`) {
		t.Fatalf("restart lost mailbox replay state: %s", retry)
	}
	response := requireRun(t, "call", "--config", config, "--http", address,
		"--token-file", filepath.Join(dir, "keys", "reader.token"),
		"agent_message_inbox", `{"box":"inbox","status":"pending","limit":10}`)
	var inbox struct {
		StructuredContent struct {
			Messages []struct{ Subject string }
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(response), &inbox); err != nil ||
		len(inbox.StructuredContent.Messages) != 1 || inbox.StructuredContent.Messages[0].Subject != "Fixture message" {
		t.Fatalf("recipient did not recover exactly one message: %v\n%s", err, response)
	}
	t.Run("acknowledge notices across pages", func(t *testing.T) {
		reader := func(tool, args string) string {
			return requireRun(t, "call", "--config", config, "--http", address,
				"--token-file", filepath.Join(dir, "keys", "reader.token"), tool, args)
		}
		reader("agent_message_subscribe", `{"topic":"topic.sample"}`)
		for n := 0; n < 12; n++ {
			payload := fmt.Sprintf(`{"kind":"notice","topic":"topic.sample","subject":"Update %d","body":"Sample","request_key":"notice-%d"}`, n, n)
			requireRun(t, "call", "--config", config, "--http", address, "agent_message_send", payload)
		}
		ack := []string{}
		seen := map[string]bool{}
		// The topic stream receives messages asynchronously, so a page can be partial.
		for len(seen) <= 12 {
			wait := 2
			if len(seen) == 12 {
				wait = 0
			}
			args, err := json.Marshal(map[string]any{"include_notices": true, "status": "done", "wait_seconds": wait, "limit": 10, "notice_ack": ack})
			if err != nil {
				t.Fatal(err)
			}
			out := reader("agent_message_inbox", string(args))
			var response struct {
				StructuredContent struct {
					Notices []struct {
						Subject string
						AckID   string `json:"ack_id"`
					}
				}
			}
			if err := json.Unmarshal([]byte(out), &response); err != nil {
				t.Fatal(err)
			}
			page := response.StructuredContent.Notices
			if strings.Contains(out, "notices_status") || len(page) > 10 || len(seen)+len(page) > 12 {
				t.Fatal("unexpected notice response")
			}
			if len(page) == 0 {
				if len(seen) != 12 {
					t.Fatalf("received %d of 12 notices", len(seen))
				}
				break
			}
			ack = nil
			for _, notice := range page {
				if notice.AckID == "" || notice.AckID == "[redacted]" || seen[notice.Subject] {
					t.Fatal("missing acknowledgement ID or redelivered notice")
				}
				ack = append(ack, notice.AckID)
				seen[notice.Subject] = true
			}
		}
	})
}

func TestRemoteUnavailableBeforeDiscovery(t *testing.T) {
	dir, config := setup(t)
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) {
		doc["agents"].(map[string]any)["writer"].(map[string]any)["services"] = []string{"offline"}
	})
	changeConfig(t, config, func(doc map[string]any) {
		doc["mcp_services"] = []map[string]any{{"name": "offline", "url": server.URL + "/mcp",
			"tools": map[string]any{"lookup": map[string]any{"description": "Read a record.",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}}}}}
	})
	out, err := run(t, "call", "--config", config, "svc_offline_lookup", "{}")
	if err == nil || !strings.Contains(out, "UPSTREAM_READ_FAILED") {
		t.Fatal("remote discovery outage should be a service failure")
	}
}

func TestCollarDownstreamAdaptersRespectLiveServiceGrants(t *testing.T) {
	dir, config := setup(t)
	var httpCalls, mcpCalls atomic.Int32
	var unavailable atomic.Bool
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/record" {
			http.NotFound(w, r)
			return
		}
		httpCalls.Add(1)
		if unavailable.Load() {
			http.Error(w, "fixture failure", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"title":"Local HTTP result"}`)
	}))
	t.Cleanup(web.Close)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID     int
			Method string
			Params map[string]any
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			w.Header().Set("MCP-Session-Id", "fixture-session")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"lookup","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}]}}`, req.ID)
		case "tools/call":
			if req.Params["name"] != "lookup" || r.Header.Get("MCP-Session-Id") != "fixture-session" {
				http.Error(w, "wrong tool or session", http.StatusBadRequest)
				return
			}
			mcpCalls.Add(1)
			if unavailable.Load() {
				http.Error(w, "fixture failure", 500)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"Local MCP result"}]}}`, req.ID)
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	}))
	t.Cleanup(remote.Close)
	catalog := filepath.Join(dir, "http.json")
	example, err := os.ReadFile(filepath.Join("..", "..", "..", "catalog.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(example), "http://127.0.0.1:9090", web.URL, 1)
	if err := os.WriteFile(catalog, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.json")
	grant := func(services []string) {
		changeConfig(t, policy, func(doc map[string]any) {
			doc["agents"].(map[string]any)["writer"].(map[string]any)["services"] = services
		})
	}
	grant([]string{"fixturehttp", "fixturemcp"})
	changeConfig(t, config, func(doc map[string]any) {
		doc["http_services"] = []string{"http.json"}
		doc["mcp_services"] = []map[string]any{{"name": "fixturemcp", "url": remote.URL + "/mcp",
			"tools": map[string]any{"lookup": map[string]any{"description": "Look up a fixture.",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}}}}}
	})
	address, _ := startHTTP(t, config)
	for _, service := range []struct{ name, result string }{
		{"fixture_http_read", "Local HTTP result"}, {"svc_fixturemcp_lookup", "Local MCP result"},
	} {
		result := requireRun(t, "call", "--config", config, "--http", address, service.name, "{}")
		if !strings.Contains(result, service.result) || !strings.Contains(result, "untrusted-content") {
			t.Fatalf("downstream tool response was missing framed output: %s", result)
		}
	}
	if out := requireRun(t, "call", "--config", config, "--http", address, "fixture_http_alias", "{}"); !strings.Contains(out, "fixture_http_read") {
		t.Fatal("alias response was missing canonical provenance")
	}
	t.Run("remote schema", func(t *testing.T) {
		out, err := run(t, "call", "--config", config, "--http", address, "svc_fixturemcp_lookup", `{"unexpected":"argument"}`)
		if err == nil || !strings.Contains(out, "CALL_REFUSED") || !strings.Contains(out, "input schema") || mcpCalls.Load() != 1 {
			t.Fatalf("expected a local schema refusal without another upstream request: calls=%d, error=%v", mcpCalls.Load(), err)
		}
	})
	t.Run("upstream failure and recovery", func(t *testing.T) {
		for _, name := range []string{"fixture_http_read", "svc_fixturemcp_lookup"} {
			unavailable.Store(true)
			out, err := run(t, "call", "--config", config, "--http", address, name, "{}")
			unavailable.Store(false)
			if err == nil || !strings.Contains(out, "UPSTREAM_READ_FAILED") || strings.Contains(out, "not dispatched") || strings.Contains(out, "fixture failure") {
				t.Fatalf("%s: %v %s", name, err, out)
			}
			requireRun(t, "call", "--config", config, "--http", address, name, "{}")
		}
	})
	changeConfig(t, policy, func(doc map[string]any) {
		doc["deny"] = map[string][]string{"writer": {"fixture_http_read"}}
	})
	if listed := requireRun(t, "list", "--config", config, "--http", address); strings.Contains(listed, "fixture_http_read") || !strings.Contains(listed, "svc_fixturemcp_lookup") {
		t.Fatal("live operation policy did not filter tools/list")
	}
	if out, err := run(t, "call", "--config", config, "--http", address, "fixture_http_read", "{}"); err == nil || !strings.Contains(out, "CALL_REFUSED") {
		t.Fatalf("the tool ceiling was not applied: %v\n%s", err, out)
	}
	t.Run("HTTP alias uses canonical policy", func(t *testing.T) {
		before := httpCalls.Load()
		out, err := run(t, "call", "--config", config, "--http", address, "fixture_http_alias", "{}")
		if err == nil || !strings.Contains(out, "CALL_REFUSED") || httpCalls.Load() != before {
			t.Fatalf("canonical deny did not refuse the alias: calls=%d, error=%v", httpCalls.Load()-before, err)
		}
	})
	grant([]string{})
	for _, name := range []string{"fixture_http_read", "svc_fixturemcp_lookup"} {
		if out, err := run(t, "call", "--config", config, "--http", address, name, "{}"); err == nil || !strings.Contains(out, "CALL_REFUSED") {
			t.Fatalf("revoked service %s did not refuse: %v\n%s", name, err, out)
		}
	}
	if httpCalls.Load() != 4 || mcpCalls.Load() != 3 {
		t.Fatalf("revoked service call reached an upstream: HTTP=%d MCP=%d", httpCalls.Load(), mcpCalls.Load())
	}
}

func TestCollarRejectsInvalidRemoteDeclarations(t *testing.T) {
	for _, entry := range []struct {
		name, service, tool, schema string
	}{
		{"schema", "fixture", "lookup", `{"type":"array"}`},
		{"service", "a", "lookup", `{"type":"object","additionalProperties":false}`},
		{"upstream", "fixture", "lookup.bad", `{"type":"object","additionalProperties":false}`},
	} {
		t.Run(entry.name, func(t *testing.T) {
			_, config := setup(t)
			changeConfig(t, config, func(doc map[string]any) {
				doc["mcp_services"] = []map[string]any{{
					"name": entry.service, "url": "http://127.0.0.1:1/mcp",
					"tools": map[string]any{entry.tool: map[string]any{"input_schema": json.RawMessage(entry.schema)}},
				}}
			})
			if _, err := run(t, "list", "--config", config); err == nil {
				t.Fatal("invalid declaration accepted at startup")
			}
		})
	}
}

func TestCollarFilesystemAliasAndReceiptAuthority(t *testing.T) {
	dir, config := setup(t)
	address, _ := startHTTP(t, config)
	call := func(tool, args string) (string, error) {
		return run(t, "call", "--config", config, "--http", address, tool, args)
	}
	policy := filepath.Join(dir, "policy.json")
	t.Run("canonical make-dir deny", func(t *testing.T) {
		listed := requireRun(t, "list", "--config", config, "--http", address)
		changeConfig(t, policy, func(doc map[string]any) {
			doc["deny"] = map[string][]string{"writer": {"workspace_make_dir"}}
		})
		out, err := call("workspace_create_directory", `{"path":"refused-folder"}`)
		if err == nil || !strings.Contains(out, "CALL_REFUSED") {
			t.Fatalf("canonical denial did not refuse the compatibility name: %v", err)
		}
		if strings.Contains(listed, "workspace_create_directory") {
			t.Fatal("the compatibility name appeared in discovery")
		}
	})
	const canonical = `{"path":"note.txt","content":"once","operation_id":"append-once"}`
	requireRun(t, "call", "--config", config, "--http", address, "workspace_append_file", canonical)
	t.Run("alias recovers canonical receipt", func(t *testing.T) {
		out, err := call("fs_append", `{"track":"workspace","path":"note.txt","content":"once","operation_id":"append-once"}`)
		if err != nil || !strings.Contains(out, "OBSERVED") {
			t.Fatalf("alias did not recover the canonical receipt: %v\n%s", err, out)
		}
	})
	t.Run("receipt follows narrowed path grant", func(t *testing.T) {
		changeConfig(t, policy, func(doc map[string]any) {
			doc["agents"].(map[string]any)["writer"].(map[string]any)["writes"] = []string{"workspace/allowed"}
		})
		out, err := call("workspace_append_file", canonical)
		if err == nil || !strings.Contains(out, "CALL_REFUSED") || strings.Contains(out, "OBSERVED") {
			t.Fatalf("a receipt bypassed the current path grant: %v\n%s", err, out)
		}
	})
	if data, err := os.ReadFile(filepath.Join(dir, "workspace", "note.txt")); err != nil || strings.Count(string(data), "once") != 1 {
		t.Fatalf("the retried append changed the file: %v", err)
	}
}

func TestCollarReceiptCapacity(t *testing.T) {
	dir, config := setup(t)
	log, err := os.OpenFile(filepath.Join(dir, "state", "receipts.jsonl"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	output := bufio.NewWriter(log)
	encoder := json.NewEncoder(output)
	for id := range 10000 {
		record := audit.Receipt{ID: fmt.Sprint(id), Actor: "writer", Tool: "workspace_append_file",
			Digest: strings.Repeat("a", 64), State: "PENDING", Time: "2026-01-01T00:00:00Z"}
		if err := encoder.Encode(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(output.Flush(), log.Close()); err != nil {
		t.Fatal(err)
	}
	address, _ := startHTTP(t, config)
	if out := requireRun(t, "call", "--config", config, "--http", address,
		"connector_action_receipts", `{"action_id":"0"}`); !strings.Contains(out, "UNKNOWN") {
		t.Fatal("a prior receipt disappeared at capacity")
	}
	out, err := run(t, "call", "--config", config, "--http", address, "workspace_append_file",
		`{"path":"capacity.txt","content":"new effect"}`)
	if err == nil || !strings.Contains(out, "CALL_REFUSED") {
		t.Fatalf("new write was accepted at receipt capacity: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "workspace", "capacity.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a write without a new receipt affected the filesystem: %v", err)
	}
}

func TestCollarRefusesAmbiguousReceipt(t *testing.T) {
	dir, config := setup(t)
	if err := os.Mkdir(filepath.Join(dir, "document-state"), 0700); err != nil {
		t.Fatal(err)
	}
	changeConfig(t, config, func(doc map[string]any) {
		track := doc["tracks"].([]any)[1].(map[string]any)
		track["read_only"] = false
		track["audit_dir"] = "document-state"
	})
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) {
		doc["agents"].(map[string]any)["writer"].(map[string]any)["writes"] = []string{"workspace", "documents"}
	})
	address, _ := startHTTP(t, config)
	const args = `{"path":"receipt.txt","content":"one effect per track","operation_id":"local-operation"}`
	first := requireRun(t, "call", "--config", config, "--http", address, "workspace_write_file", args)
	requireRun(t, "call", "--config", config, "--http", address, "documents_write_file", args)
	var result struct {
		StructuredContent struct {
			ID string `json:"action_id"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(first), &result); err != nil || result.StructuredContent.ID == "" {
		t.Fatalf("write did not return an action ID: %v", err)
	}
	out, err := run(t, "call", "--config", config, "--http", address,
		"connector_action_receipts", fmt.Sprintf(`{"action_id":%q}`, result.StructuredContent.ID))
	if err == nil || !strings.Contains(out, "CALL_REFUSED") {
		t.Fatal("lookup selected a receipt despite the same ID in two stores")
	}
}

func TestCollarRefusesDownstreamWriteWithoutApprovalAuthority(t *testing.T) {
	dir, config := setup(t)
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		fmt.Fprint(w, `{"changed":true}`)
	}))
	defer upstream.Close()
	catalog := fmt.Sprintf(`{"provider":{"id":"fixturehttp","origin":%q,"public":true,"allow_http":true,
		"bounds":{"timeout_ms":3000,"request_bytes":4096,"response_bytes":4096,"pages":1,"requests_per_minute":60}},
		"routes":[{"name":"fixture_http_write","provider":"fixturehttp","operation":"record","description":"Write the fixture record.",
			"effect":"write_side_effect","approval":"fixture_write","readback":"fixture_receipt",
			"input_schema":{"type":"object","additionalProperties":false,"properties":{}},
			"method":"POST","path":"/record","resources":{},"profiles":["full"],"projector":"verified"}]}`, upstream.URL)
	if err := os.WriteFile(filepath.Join(dir, "http.json"), []byte(catalog), 0600); err != nil {
		t.Fatal(err)
	}
	changeConfig(t, config, func(doc map[string]any) {
		doc["http_services"] = []string{"http.json"}
	})
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) {
		writer := doc["agents"].(map[string]any)["writer"].(map[string]any)
		writer["services"] = []string{"fixturehttp"}
		writer["tools"] = []string{"fixture_http_write"}
	})
	_, err := run(t, "list", "--config", config)
	if err == nil || !strings.Contains(err.Error(), "only read operations") || upstreamCalls.Load() != 0 {
		t.Fatal("write catalog must fail before contacting the service")
	}
}

func TestCollarBuiltinFollowsLiveLocalPolicy(t *testing.T) {
	dir, config := setup(t)
	address, _ := startHTTP(t, config)
	const name = "connector_capabilities"
	const entry = `"name":"` + name + `"`
	if listed := requireRun(t, "list", "--config", config, "--http", address); !strings.Contains(listed, entry) {
		t.Fatal("configured caller could not discover the builtin")
	}
	requireRun(t, "call", "--config", config, "--http", address, name, "{}")
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) {
		doc["deny"] = map[string][]string{"writer": {name}}
	})
	listed := requireRun(t, "list", "--config", config, "--http", address)
	out, err := run(t, "call", "--config", config, "--http", address, name, "{}")
	if strings.Contains(listed, entry) || err == nil || !strings.Contains(out, "CALL_REFUSED") {
		t.Fatalf("builtin bypassed the live local deny: listed=%v, error=%v", strings.Contains(listed, entry), err)
	}
}

func TestCollarRecoversDefiniteFilesystemRefusal(t *testing.T) {
	dir, config := setup(t)
	folder := filepath.Join(dir, "workspace", "locked")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(folder, "note.txt")
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(folder, 0700); err != nil {
			t.Error(err)
		}
	})
	if os.Geteuid() == 0 {
		t.Skip("the fixture needs a caller subject to directory permissions")
	}
	address, stop := startHTTP(t, config)
	const args = `{"path":"locked/note.txt","content":"new content","operation_id":"refused-after-prepare"}`
	lookupID := func(address string) string {
		t.Helper()
		out, err := run(t, "call", "--config", config, "--http", address, "workspace_write_file", args)
		if err == nil || !strings.Contains(out, "not dispatched") {
			t.Fatalf("the failed stage write was reported as uncertain: %v\n%s", err, out)
		}
		var result struct {
			StructuredContent struct {
				Error struct {
					ActionID string `json:"action_id"`
				} `json:"error"`
			} `json:"structuredContent"`
		}
		if err := json.Unmarshal([]byte(out), &result); err != nil || result.StructuredContent.Error.ActionID == "" {
			t.Fatalf("failed write did not return a receipt ID: %v", err)
		}
		return result.StructuredContent.Error.ActionID
	}
	id := lookupID(address)
	stop()
	if err := os.Chmod(folder, 0700); err != nil {
		t.Fatal(err)
	}
	address, _ = startHTTP(t, config)
	receipt := requireRun(t, "call", "--config", config, "--http", address,
		"connector_action_receipts", fmt.Sprintf(`{"action_id":%q}`, id))
	if !strings.Contains(receipt, `"state":"REFUSED"`) || lookupID(address) != id {
		t.Fatal("restart did not preserve the refused receipt under the same ID")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "unchanged" {
		t.Fatalf("retry changed a definitely refused target: %v", err)
	}
}

func TestExampleReaderAndWriter(t *testing.T) {
	dir, writer := setup(t)
	example, err := os.ReadFile(filepath.Join("..", "..", "..", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	reader := filepath.Join(dir, "reader.json")
	if err := os.WriteFile(reader, example, 0600); err != nil {
		t.Fatal(err)
	}
	requireRun(t, "doctor", "--config", reader)
	requireRun(t, "call", "--config", writer, "workspace_append_file",
		`{"path":"draft.txt","content":"writer only","operation_id":"reader-example"}`)
	out, err := run(t, "call", "--config", reader, "fs_read", `{"track":"workspace","path":"draft.txt"}`)
	if err == nil || !strings.Contains(out, "CALL_REFUSED") || strings.Contains(out, "writer only") {
		t.Fatal("reader should be refused access to the writer's draft")
	}
	if got := requireRun(t, "call", "--config", reader, "documents_read", `{"path":"welcome.txt"}`); !strings.Contains(got, "serving this local document") {
		t.Fatal("reader could not read the welcome file after refusal")
	}
}

func TestLocalWorkspacePermissionsAndExclusiveWriter(t *testing.T) {
	dir, cfg := setup(t)
	requireRun(t, "call", "--config", cfg, "workspace_make_dir", `{"path":"work"}`)
	requireRun(t, "call", "--config", cfg, "workspace_write_file", `{"path":"work/note","content":"local"}`)
	for _, name := range []string{"work", "work/note"} {
		info, err := os.Stat(filepath.Join(dir, "workspace", name))
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("unexpected group or other access to %s", name)
		}
	}
	_, stop := startHTTP(t, cfg)
	if _, err := run(t, "doctor", "--config", cfg); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Fatal("expected an explicit receipt lock error")
	}
	stop()
	requireRun(t, "doctor", "--config", cfg)
	if out, err := run(t, "call", "--config", cfg, "documents_read", `{"path":"absent.txt"}`); err == nil || !strings.Contains(out, "File not found") {
		t.Fatal("expected a missing file error")
	}
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) { doc["denyy"] = map[string]any{"writer": []string{"fs_read"}} })
	if _, err := run(t, "doctor", "--config", cfg); err == nil || !strings.Contains(err.Error(), "invalid collar access policy") {
		t.Fatal("unknown policy field accepted")
	}
}

func TestCustomTrackExclusions(t *testing.T) {
	dir, config := setup(t)
	changeConfig(t, config, func(doc map[string]any) {
		doc["tracks"].([]any)[1].(map[string]any)["name"] = "notes"
	})
	changeConfig(t, filepath.Join(dir, "policy.json"), func(doc map[string]any) {
		row := doc["agents"].(map[string]any)["writer"].(map[string]any)
		row["tracks"] = []string{"notes", "workspace"}
		row["exclude_paths"] = []string{"notes/private.txt"}
	})
	if err := os.WriteFile(filepath.Join(dir, "documents", "private.txt"), []byte("hidden fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "call", "--config", config, "notes_read", `{"path":"private.txt"}`)
	if err == nil || !strings.Contains(out, "CALL_REFUSED") || strings.Contains(out, "hidden fixture") {
		t.Fatal("excluded file accessible")
	}
	got := requireRun(t, "call", "--config", config, "notes_read", `{"path":"welcome.txt"}`)
	var result struct{ StructuredContent map[string]any }
	if json.Unmarshal([]byte(got), &result) != nil || !strings.Contains(fmt.Sprint(result.StructuredContent["result"]), "serving this local document") || result.StructuredContent["Value"] != nil {
		t.Fatal("invalid structured file result")
	}
}
