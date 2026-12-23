package remotemcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/remotemcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/specengine"
)

func TestRemoteMCPDiscoveryEpochAndTransport(t *testing.T) {
	var listings, calls, registered atomic.Int32
	var epoch atomic.Int32
	var rotate atomic.Bool
	// 1: every reply repeats the session (the MCP Python SDK); 2: initialize
	// names two different sessions; 3: a later reply names another session.
	var sessionMode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer fixture-access-token" {
			t.Error("wrong remote origin path or credential")
		}
		if r.Method == "DELETE" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var request struct {
			ID     int
			Method string
			Params map[string]any
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("invalid JSON-RPC request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch request.Method {
		case "initialize":
			w.Header().Set("MCP-Session-Id", "fixture-session")
			if sessionMode.Load() == 2 {
				w.Header().Add("MCP-Session-Id", "other-session")
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, request.ID)
		case "notifications/initialized":
			if r.Header.Get("MCP-Protocol-Version") != "2025-06-18" || r.Header.Get("MCP-Session-Id") != "fixture-session" {
				t.Error("lost negotiated MCP session")
			}
			switch sessionMode.Load() {
			case 1:
				w.Header().Set("MCP-Session-Id", "fixture-session")
			case 3:
				w.Header().Set("MCP-Session-Id", "other-session")
			}
			w.WriteHeader(202)
		case "tools/list":
			if sessionMode.Load() == 1 {
				w.Header().Set("MCP-Session-Id", "fixture-session")
			}
			listings.Add(1)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"search","inputSchema":{"type":"object"}},{"name":"hidden","inputSchema":{"type":"object"}}]}}`, request.ID)
		case "tools/call":
			calls.Add(1)
			if request.Params["name"] != "search" {
				t.Error("wrong upstream name")
			}
			w.Header().Set("Content-Type", "text/event-stream")
			if rotate.Load() {
				epoch.Add(1)
			}
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"raw provider text\"}]}}\n\n", request.ID)
			w.(http.Flusher).Flush()
			// A streamable HTTP peer can keep its stream open after delivering
			// the result. The proxy must finish without waiting for EOF.
			<-r.Context().Done()
		default:
			t.Error("unexpected JSON-RPC method")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	p, err := remotemcp.New(remotemcp.Config{Timeout: 2 * time.Second, DiscoveryTTL: time.Minute, BodyLimit: 16384, PageLimit: 4, CacheEntries: 8}, remotemcp.Dependencies{
		Current: func(_ context.Context, row, profile, scope string) (remotemcp.Subject, remotemcp.Declaration, error) {
			if row == "blocked" {
				return remotemcp.Subject{}, remotemcp.Declaration{}, specengine.ErrDenied
			}
			return remotemcp.Subject{Row: row, Profile: profile, Epoch: fmt.Sprint(epoch.Load())},
				remotemcp.Declaration{Scope: scope, Origin: server.URL, Path: "/mcp", CredentialID: "declared-example", CredentialVersion: "one",
					Tools: map[string]remotemcp.Rule{"search": {Effect: specengine.Read, Class: "private", Resources: map[string]string{"project": "project"}}}}, nil
		},
		Credential: func(context.Context, remotemcp.Subject, remotemcp.Declaration) (remotemcp.Credentials, error) {
			return remotemcp.Credentials{Bearer: "fixture-access-token", Secrets: []string{"fixture-refresh-value"}}, nil
		},
		RegisterSecrets: func(_ context.Context, _ remotemcp.Subject, values []string) error {
			if len(values) != 2 || values[0] != "fixture-refresh-value" {
				t.Error("credential fields did not reach redactor")
			}
			registered.Add(1)
			return nil
		},
		Authorize: func(_ context.Context, intent specengine.Intent) error {
			if intent.Resources["classification"] != "private" || intent.Arguments != nil && intent.Resources["project"] != "allowed" {
				return specengine.ErrDenied
			}
			return nil
		},
		Redact: func(_ context.Context, _ specengine.Intent, raw json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(strings.ReplaceAll(string(raw), "raw provider text", "redacted result")), nil
		},
		Transport: func(string) http.RoundTripper { return server.Client().Transport },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		list, err := p.List(ctx, "row", "example", "example")
		if err != nil || len(list) != 1 || list[0].Name != "svc_example_search" {
			t.Fatalf("tools: %+v %v", list, err)
		}
	}
	if listings.Load() != 1 {
		t.Fatalf("discovery used %d listings", listings.Load())
	}
	epoch.Add(1)
	if _, err := p.List(ctx, "row", "example", "example"); err != nil || listings.Load() != 2 {
		t.Fatalf("epoch did not invalidate: %v, %d", err, listings.Load())
	}
	for _, request := range []struct{ row, name, args string }{
		{"blocked", "svc_example_search", `{"project":"allowed"}`},
		{"row", "svc_example_hidden", `{"project":"allowed"}`},
		{"row", "svc_example_search", `{"project":"other"}`},
	} {
		_, err := p.Call(ctx, request.name, specengine.Call{Caller: request.row, Profile: "example", Arguments: json.RawMessage(request.args)})
		if !errors.Is(err, specengine.ErrDenied) || calls.Load() != 0 {
			t.Fatalf("disallowed upstream call: %v, %d", err, calls.Load())
		}
	}
	call := specengine.Call{Caller: "row", Profile: "example", Arguments: json.RawMessage(`{"project":"allowed"}`)}
	value, err := p.Call(ctx, "svc_example_search", call)
	if err != nil || !strings.Contains(value, "<untrusted-content") || !strings.Contains(value, "redacted result") ||
		strings.Contains(value, "raw provider text") || registered.Load() < 3 {
		t.Fatalf("MCP result: %s %v", value, err)
	}
	rotate.Store(true)
	if value, err = p.Call(ctx, "svc_example_search", call); !errors.Is(err, specengine.ErrDenied) || value != "" {
		t.Fatalf("result after revocation: %q %v", value, err)
	}
	rotate.Store(false)
	list, err := p.List(ctx, "row", "example", "testservice")
	if err != nil || len(list) != 1 || list[0].Name != "svc_testservice_search" {
		t.Fatalf("service namespace: %+v %v", list, err)
	}
	// service (FastMCP) repeats the assigned session on every reply: the
	// same session. Two sessions in one reply, or a new one later, are not.
	for mode, ok := range map[int32]bool{1: true, 2: false, 3: false} {
		sessionMode.Store(mode)
		epoch.Add(1)
		list, err := p.List(ctx, "row", "example", "example")
		if ok && (err != nil || len(list) != 1) || !ok && !errors.Is(err, specengine.ErrUpstream) {
			t.Fatalf("session mode %d: %+v %v", mode, list, err)
		}
	}
}
