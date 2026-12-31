package collar_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func catalogHints(t *testing.T, f fixture, url string, options ...string) map[string]object {
	t.Helper()
	raw := requireRun(t, append([]string{"list", "--config", f.config, "--http", url}, options...)...)
	var list struct {
		Tools []struct {
			Name        string
			Annotations object
		}
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil || len(list.Tools) == 0 {
		t.Fatalf("tools/list: %v: %s", err, raw)
	}
	hints := map[string]object{}
	for _, tool := range list.Tools {
		for _, key := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			if _, ok := tool.Annotations[key].(bool); !ok {
				t.Errorf("%s lacks a boolean %s", tool.Name, key)
			}
		}
		hints[tool.Name] = tool.Annotations
	}
	return hints
}

func TestCatalogAnnotations(t *testing.T) {
	f := setup(t)
	f.catalog(t, object{"origin": "http://127.0.0.1:1"},
		route("get", "read", "GET", "/tasks", nil), route("create", "write", "POST", "/tasks", nil),
		route("update_task", "write", "POST", "/tasks", nil), route("remove", "destructive", "DELETE", "/tasks", nil))
	f.configure(t, func(doc object) {
		doc["mcp_services"] = []object{{"name": "docs", "url": "https://docs.example/mcp", "tools": object{"search": object{"description": "Search docs.", "input_schema": json.RawMessage(noInput)}}}}
	})
	f.grant(t, "writer", object{"services": []string{"tasks", "docs"}, "service_writes": []string{"tasks", "tasks/remove"}})
	s := f.serve(t)
	hints := catalogHints(t, f, s.url)
	for _, name := range []string{"documents_read", "workspace_make_dir", "workspace_copy_file", "file_transfer_download", "describe_tool"} {
		if hints[name]["destructiveHint"] != false || hints[name]["openWorldHint"] != false {
			t.Errorf("%s: %v", name, hints[name])
		}
	}
	for _, name := range []string{"tasks_get", "tasks_create", "tasks_update_task", "tasks_remove", "svc_docs_search"} {
		if hints[name]["openWorldHint"] != true {
			t.Errorf("%s: %v", name, hints[name])
		}
	}
	for _, name := range []string{"tasks_get", "tasks_create"} {
		if hints[name]["destructiveHint"] != false {
			t.Errorf("%s: %v", name, hints[name])
		}
	}
	for _, name := range []string{"workspace_write_file", "file_transfer_upload", "tasks_update_task", "tasks_remove", "call_tool"} {
		if hints[name]["destructiveHint"] != true {
			t.Errorf("%s: %v", name, hints[name])
		}
	}
	compact := catalogHints(t, f, s.url, "--compact")
	if hints["call_tool"]["openWorldHint"] != false || compact["core_call"]["openWorldHint"] != false || compact["services_call"]["openWorldHint"] != true || compact["files_call"]["destructiveHint"] != true {
		t.Errorf("compact: %v", compact)
	}
}

func TestMessageAnnotations(t *testing.T) {
	f, _ := messaging(t)
	s := f.serve(t)
	hints := catalogHints(t, f, s.url)
	if hints["agent_message_subscribe"]["destructiveHint"] != false || hints["agent_message_reply"]["destructiveHint"] != true || hints["agent_message_view"]["readOnlyHint"] != true {
		t.Error("wrong message annotations")
	}
	compact := catalogHints(t, f, s.url, "--compact")
	if hints["agent_message_reply"]["openWorldHint"] != false || compact["messaging_call"]["openWorldHint"] != false {
		t.Error("local messaging must be closed world")
	}
}

func TestDoctorMCP(t *testing.T) {
	f := setup(t)
	s := f.serve(t)
	args := []string{"doctor", "--mcp", "--config", f.config, "--token-file", f.reader}
	requireFailure(t, "--http", args...)
	args = append(args, "--http", s.url)
	if out := requireRun(t, args...); !strings.Contains(out, `"read":"passed"`) {
		t.Fatal(out)
	}
	if out := requireRun(t, append(args, "--compact")...); !strings.Contains(out, `"read":"skipped"`) {
		t.Fatal(out)
	}
	f.grant(t, "reader", object{"tools": []string{"documents_read"}})
	if out := requireRun(t, args...); !strings.Contains(out, `"read":"skipped"`) {
		t.Fatal(out)
	}
	f.grant(t, "reader", object{"revoked": true})
	requireFailure(t, "initialize failed", args...)
}

func TestDoctorMCPFailures(t *testing.T) {
	f := setup(t)
	for _, cause := range []string{"initialize", "principal", "tools/list", "idempotentHint", "read failed"} {
		t.Run(cause, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct{ ID int }
				_ = json.NewDecoder(r.Body).Decode(&req)
				var result any
				switch req.ID {
				case 0:
					w.WriteHeader(http.StatusAccepted)
					return
				case 1:
					if cause == "initialize" {
						w.WriteHeader(http.StatusUnauthorized)
						_ = json.NewEncoder(w).Encode(object{"error": object{"message": r.Header.Get("Authorization")}})
						return
					}
					result = object{"protocolVersion": "2025-11-25", "capabilities": object{"tools": object{}}}
				case 2:
					agent := r.Header.Get("Authorization")
					if cause == "principal" {
						agent = ""
					}
					result = object{"structuredContent": object{"caller": object{"agent": agent}}}
				case 3:
					hints := object{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
					if cause == "idempotentHint" {
						delete(hints, cause)
					}
					tools := []object{{"name": "describe_tool", "annotations": hints}}
					if cause == "tools/list" {
						tools = nil
					}
					result = object{"tools": tools}
				case 4:
					result = object{"isError": true}
				}
				_ = json.NewEncoder(w).Encode(object{"jsonrpc": "2.0", "id": req.ID, "result": result})
			}))
			defer server.Close()
			out, err := run(t, "doctor", "--config", f.config, "--mcp", "--http", server.URL)
			if err == nil || !strings.Contains(err.Error(), cause) || strings.Contains(out+err.Error(), f.bearer(t, "writer")) {
				t.Fatal("wrong or unsafe doctor report")
			}
		})
	}
}
