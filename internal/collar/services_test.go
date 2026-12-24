package collar_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const noInput = `{"type":"object","properties":{},"additionalProperties":false}`

func route(name, effect, method, path string, extra object) object {
	r := object{"name": "tasks_" + name, "operation": name, "description": "Fixture " + name + ".", "effect": effect,
		"method": method, "path": path, "input_schema": json.RawMessage(noInput)}
	for key, value := range extra {
		r[key] = value
	}
	return r
}

func stringInput(names ...string) json.RawMessage {
	properties := object{}
	for _, name := range names {
		properties[name] = object{"type": "string", "maxLength": 200}
	}
	raw, _ := json.Marshal(object{"type": "object", "additionalProperties": false, "properties": properties, "required": names})
	return raw
}

// catalog adds one HTTP service named tasks to the fixture.
func (f fixture) catalog(t *testing.T, provider object, routes ...object) {
	t.Helper()
	full := object{"id": "tasks", "public": true, "allow_http": true,
		"bounds": object{"timeout_ms": 5000, "request_bytes": 4096, "response_bytes": 65536, "pages": 1, "requests_per_minute": 600}}
	for name, value := range provider {
		full[name] = value
	}
	f.write(t, "tasks.json", object{"provider": full, "routes": routes})
	f.configure(t, func(doc object) { doc["http_services"] = []string{"tasks.json"} })
}

func TestServiceWritesNeedAnExactGrant(t *testing.T) {
	f := setup(t)
	var mu sync.Mutex
	var requests []string
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		switch {
		case r.Method == "PUT":
			w.WriteHeader(http.StatusConflict)
		case r.Method == "PATCH":
			w.WriteHeader(http.StatusBadGateway)
		case r.Method == "DELETE":
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprint(w, `{"id":"7"}`)
		}
	}))
	t.Cleanup(web.Close)
	title := object{"input_schema": stringInput("title"), "body": object{"title": "title"}}
	byID := object{"input_schema": stringInput("id")}
	f.catalog(t, object{"origin": web.URL},
		route("get", "read", "GET", "/tasks/{id}", byID),
		route("create", "write", "POST", "/tasks", title),
		route("replace", "write", "PUT", "/tasks/{id}", byID),
		route("amend", "write", "PATCH", "/tasks/{id}", byID),
		route("remove", "destructive", "DELETE", "/tasks/{id}", byID))
	sent := func(want int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(requests) != want {
			t.Fatalf("the service received %d requests, want %d: %v", len(requests), want, requests)
		}
	}
	one := object{"id": "7"}
	f.refused(t, `"tasks" in its services`, "tasks_get", one)
	f.grant(t, "writer", object{"services": []string{"tasks"}})
	f.must(t, "tasks_get", one)
	denied := f.refused(t, `"tasks/create" in its service_writes`, "tasks_create", object{"title": "A"})
	if state := f.receipt(t, denied.string("error.action_id")); state != "REFUSED" {
		t.Fatalf("a denied service write has the receipt state %q", state)
	}
	// A refused call leaves its receipt even when its arguments are invalid.
	denied = f.refused(t, "service_writes", "tasks_create", object{"title": "A", "operation_id": ""})
	if state := f.receipt(t, denied.string("error.action_id")); state != "REFUSED" {
		t.Fatalf("a denied write with an empty operation_id has the receipt state %q", state)
	}
	sent(1)
	f.grant(t, "writer", object{"service_writes": []string{"tasks"}})
	create := object{"title": "A", "operation_id": "create-a"}
	created := f.must(t, "tasks_create", create)
	if created.string("result.id") != "7" || f.receipt(t, created.string("action_id")) != "OBSERVED" {
		t.Fatalf("a granted write: %v", created.Structured)
	}
	if again := f.must(t, "tasks_create", create); again.string("state") != "OBSERVED" {
		t.Fatalf("a repeat of the write: %v", again.Structured)
	}
	sent(2)
	if got := requests[1]; got != `POST /tasks {"title":"A"}` {
		t.Fatalf("the service received %s", got)
	}
	// The grant for a whole service never covers a destructive operation.
	f.refused(t, `"tasks/remove" in its service_writes`, "tasks_remove", one)
	sent(2)
	f.grant(t, "writer", object{"service_writes": []string{"tasks", "tasks/remove"}})
	f.must(t, "tasks_remove", one)
	rejected := f.refused(t, "HTTP status 409", "tasks_replace", one)
	if state := f.receipt(t, rejected.string("error.action_id")); state != "REFUSED" {
		t.Fatalf("a rejected write has the receipt state %q", state)
	}
	unclear := f.call(t, "tasks_amend", one)
	if unclear.string("error.code") != "OUTCOME_UNKNOWN" || f.receipt(t, unclear.string("error.action_id")) != "UNKNOWN" {
		t.Fatalf("a write that failed upstream: %s", unclear.text())
	}
	sent(5)
	listed := requireRun(t, "list", "--config", f.config, "--token-file", f.reader)
	if strings.Contains(listed, "tasks_") {
		t.Fatal("an agent without the service can see its tools")
	}
}

func TestServiceRequests(t *testing.T) {
	f := setup(t)
	f.grant(t, "writer", object{"services": []string{"tasks"}})
	var escaped atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { escaped.Store(true) }))
	t.Cleanup(other.Close)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/projects/":
			_ = json.NewEncoder(w).Encode(object{"agent": r.UserAgent(), "version": r.Header.Get("Notion-Version")})
		case "/links":
			_ = json.NewEncoder(w).Encode(object{"page": "https://service.example/tasks/7",
				"signed": "https://files.example/a?X-Amz-Signature=abcdef0123456789&part=1",
				"login":  "https://user:hunter2hunter2@db.example/x", "header": "Authorization: Bearer abcdefghijklmnop",
				"api_key": "0123456789abcdef",
				"clone":   "git clone https://deploytoken0123456789@git.example/x.git",
				"at":      "https://user:p@ssw0rd@db.example/x",
				"html":    "https://files.example/a?part=1&amp;sig=htmlsignature99",
				"json":    `{"url":"https://files.example/a?part=1\u0026sig=jsonsignature99"`,
				"camel":   "https://files.example/a?accessToken=camelcase99",
				"slashes": `{"url":"https:\/\/user:slashpass99@db.example\/x"`,
				"hook":    `{"url":"https:\/\/hooks.slack.com\/services\/T0\/B0\/hookpart99"`,
				"aws":     "aws_secret_access_key = awstext99", "SecretAccessKey": "awsfield99"})
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		default:
			_ = json.NewEncoder(w).Encode(object{"path": r.URL.EscapedPath()})
		}
	}))
	t.Cleanup(web.Close)
	provider := object{"origin": web.URL, "static_headers": object{"User-Agent": "tasks-client/1", "Notion-Version": "2025-09-03", "Accept": "application/json"}}
	f.catalog(t, provider,
		route("projects", "read", "GET", "/projects/", nil), route("links", "read", "GET", "/links", nil), route("away", "read", "GET", "/away", nil),
		route("get", "read", "GET", "/items/{id}/", object{"input_schema": stringInput("id")}))
	if got := f.must(t, "tasks_projects", object{}); got.string("agent") != "tasks-client/1" || got.string("version") != "2025-09-03" {
		t.Fatalf("static headers: %v", got.Structured)
	}
	if got := f.must(t, "tasks_get", object{"id": "a b"}); got.string("path") != "/items/a%20b/" {
		t.Fatalf("path: %v", got.Structured)
	}
	for _, id := range []string{"..", "a/b", "%2e%2e", ""} {
		f.refused(t, "Invalid arguments", "tasks_get", object{"id": id})
	}
	if got := f.call(t, "tasks_away", object{}); !got.IsError || escaped.Load() {
		t.Fatalf("a redirect was followed: %s", got.text())
	}
	for _, all := range []bool{false, true} {
		f.configure(t, func(doc object) { doc["redact_urls"] = all })
		got := f.must(t, "tasks_links", object{})
		if visible := got.string("page") == "https://service.example/tasks/7"; visible == all {
			t.Errorf("redact_urls %v: page is %q", all, got.string("page"))
		}
		for _, secret := range []string{"abcdef0123456789", "hunter2hunter2", "abcdefghijklmnop", "0123456789abcdef",
			"deploytoken", "ssw0rd", "htmlsignature", "jsonsignature", "camelcase", "slashpass", "hookpart",
			"awstext", "awsfield"} {
			if strings.Contains(got.text(), secret) {
				t.Errorf("redact_urls %v: the result holds %q", all, secret)
			}
		}
	}
	for _, test := range []struct {
		cause    string
		provider object
		route    object
	}{
		{"link-local", object{"origin": "https://169.254.169.254", "allow_http": false, "allow_private": true}, nil},
		{"allow_private", object{"origin": "https://10.0.0.1", "allow_http": false}, nil},
		{"loopback origin", object{"origin": "http://service.example"}, nil},
		{"static_headers", object{"static_headers": object{"X-Api-Key": "k"}}, nil},
		{"static_headers", object{"static_headers": object{"Authorization": "k"}}, nil},
		{"path must", nil, route("up", "read", "GET", "/a/../b", nil)},
		{"destructive", nil, route("remove", "write", "DELETE", "/a", nil)},
		{"a read uses GET", nil, route("post", "read", "POST", "/a", nil)},
		{"response_bytes must be from 1 to 16777216", object{"bounds": object{"timeout_ms": 5000, "request_bytes": 4096,
			"response_bytes": 16<<20 + 1, "pages": 1, "requests_per_minute": 600}}, nil},
		{"unknown field", nil, route("typo", "read", "GET", "/a", object{"efect": "read"})},
	} {
		full := object{"origin": web.URL}
		for name, value := range test.provider {
			full[name] = value
		}
		if test.route == nil {
			test.route = route("ok", "read", "GET", "/a", nil)
		}
		f.catalog(t, full, test.route)
		requireFailure(t, test.cause, "list", "--config", f.config)
	}
	// Otherwise a grant for the write would cover the destructive route too.
	second := route("save", "destructive", "POST", "/b", object{"name": "tasks_wipe"})
	f.catalog(t, object{"origin": web.URL}, route("save", "write", "POST", "/a", nil), second)
	requireFailure(t, `the operation "save"`, "list", "--config", f.config)
}

func TestShutdownFinishesCalls(t *testing.T) {
	f := setup(t)
	f.grant(t, "writer", object{"services": []string{"tasks"}, "service_writes": []string{"tasks"}})
	started := make(chan struct{})
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(time.Second)
		fmt.Fprint(w, `{"id":"7"}`)
	}))
	t.Cleanup(web.Close)
	f.catalog(t, object{"origin": web.URL}, route("create", "write", "POST", "/tasks", nil))
	s := f.serve(t)
	type reply struct {
		out string
		err error
	}
	replied := make(chan reply, 1)
	go func() {
		out, err := run(t, "call", "--config", f.config, "--http", s.url, "tasks_create", "{}")
		replied <- reply{out, err}
	}()
	select {
	case <-started:
	case got := <-replied:
		t.Fatalf("the call did not reach the service: %v %s", got.err, got.out)
	}
	s.stop()
	got := <-replied
	var r result
	if got.err != nil || json.Unmarshal([]byte(got.out), &r) != nil || f.receipt(t, r.string("action_id")) != "OBSERVED" {
		t.Fatalf("a call during the shutdown: %v %s", got.err, got.out)
	}
}

func TestExampleCatalog(t *testing.T) {
	f := setup(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(object{"path": r.URL.Path})
	}))
	t.Cleanup(web.Close)
	root := fixture{dir: "../.."}
	var catalog, config object
	// The catalogs in the documentation must load as they are printed.
	guide := strings.Split(root.file(t, "docs/catalogs.md"), "```json\n")
	documented, _, _ := strings.Cut(guide[1], "```")
	servers, _, _ := strings.Cut(guide[len(guide)-1], "```")
	f.write(t, "tasks.json", json.RawMessage(documented))
	f.configure(t, func(doc object) {
		doc["http_services"] = []string{"tasks.json"}
		var remote object
		if err := json.Unmarshal([]byte("{"+servers+"}"), &remote); err != nil {
			t.Fatal(err)
		}
		doc["mcp_services"] = remote["mcp_services"]
	})
	f.grant(t, "writer", object{"services": []string{"tasks", "docs"}, "service_writes": []string{"tasks/create_task"}})
	listed := requireRun(t, "list", "--config", f.config)
	for name, want := range map[string]bool{"tasks_get_task": true, "tasks_create_task": true, "tasks_delete_task": false, "svc_docs_search": true} {
		if strings.Contains(listed, name) != want {
			t.Errorf("documented catalog: %s listed is not %v", name, want)
		}
	}
	for name, into := range map[string]*object{"catalog.example.json": &catalog, "config.example.json": &config} {
		if err := json.Unmarshal([]byte(root.file(t, name)), into); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	f.write(t, "github.json", catalog)
	f.write(t, "collar.json", config)
	f.grant(t, "writer", object{"services": []string{"github"}, "service_writes": []string{}})
	requireRun(t, "doctor", "--config", f.config)
	provider := catalog["provider"].(object)
	provider["origin"], provider["allow_http"] = web.URL, true
	f.write(t, "github.json", catalog)
	if got := f.must(t, "github_get_repository", object{"owner": "golang", "repo": "go"}); got.string("path") != "/repos/golang/go" {
		t.Fatalf("example route: %v", got.Structured)
	}
}

func TestRemoteMCPService(t *testing.T) {
	f := setup(t)
	f.grant(t, "writer", object{"services": []string{"remote"}})
	// 1: every reply repeats the session ID, as the MCP Python SDK does. 2:
	// initialize names two sessions. 3: a later reply names another session.
	var mode, calls, listings atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var message struct {
			ID     int
			Method string
		}
		if json.NewDecoder(r.Body).Decode(&message) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := func(result string) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, message.ID, result)
		}
		if message.Method == "initialize" || mode.Load() == 1 {
			w.Header().Set("MCP-Session-Id", "one")
		} else if r.Header.Get("MCP-Session-Id") != "one" {
			t.Error("the client lost its session")
		}
		if message.Method == "initialize" && mode.Load() == 2 {
			w.Header().Add("MCP-Session-Id", "two")
		}
		switch message.Method {
		case "initialize":
			reply(`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}`)
		case "notifications/initialized":
			if mode.Load() == 3 {
				w.Header().Set("MCP-Session-Id", "two")
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			listings.Add(1)
			reply(`{"tools":[{"name":"search","inputSchema":{"type":"object"}},{"name":"delete","inputSchema":{"type":"object"}}]}`)
		case "tools/call":
			calls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"found, token=abcdef0123456789\"}]}}\n\n", message.ID)
			w.(http.Flusher).Flush()
			<-r.Context().Done() // the client must not wait for the stream to end
		}
	}))
	t.Cleanup(remote.Close)
	f.configure(t, func(doc object) {
		doc["mcp_services"] = []object{{"name": "remote", "url": remote.URL + "/mcp", "tools": object{
			"search":  object{"description": "Search.", "input_schema": json.RawMessage(noInput)},
			"retired": object{"description": "No longer offered.", "input_schema": json.RawMessage(noInput)}}}}
	})
	s := f.serve(t)
	for range 2 {
		got := f.must(t, "svc_remote_search", object{}, "--http", s.url).text()
		if !strings.Contains(got, "found") || strings.Contains(got, "abcdef0123456789") {
			t.Fatalf("remote result: %s", got)
		}
	}
	if listings.Load() != 1 {
		t.Errorf("two calls listed the remote tools %d times", listings.Load())
	}
	f.refused(t, "Invalid arguments", "svc_remote_search", object{"extra": 1}, "--http", s.url)
	f.refused(t, `"remote" in its services`, "svc_remote_search", object{}, "--http", s.url, "--token-file", f.reader)
	f.refused(t, "unavailable", "svc_remote_delete", object{}, "--http", s.url)
	if got := f.call(t, "svc_remote_retired", object{}, "--http", s.url); got.string("error.code") != "UPSTREAM_READ_FAILED" {
		t.Errorf("a tool the server no longer offers: %s", got.text())
	}
	if calls.Load() != 2 {
		t.Errorf("the remote server received %d calls", calls.Load())
	}
	for session, ok := range map[int32]bool{1: true, 2: false, 3: false} {
		mode.Store(session)
		if got := f.call(t, "svc_remote_search", object{}, "--http", s.url); got.IsError == ok {
			t.Errorf("session mode %d: %s", session, got.text())
		}
	}
	remote.CloseClientConnections()
	remote.Close()
	if got := f.call(t, "svc_remote_search", object{}, "--http", s.url); got.string("error.code") != "UPSTREAM_READ_FAILED" {
		t.Errorf("an unreachable server: %s", got.text())
	}
}
