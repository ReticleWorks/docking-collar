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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/collar"
)

type object = map[string]any

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	err := collar.Run(ctx, args, strings.NewReader(""), &out, io.Discard)
	return out.String(), errors.Join(err, ctx.Err())
}

func requireRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := run(t, args...)
	if err != nil {
		t.Fatalf("collar %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// requireFailure runs a command that must fail and name the cause.
func requireFailure(t *testing.T, cause string, args ...string) {
	t.Helper()
	out, err := run(t, args...)
	if err == nil || !strings.Contains(err.Error(), cause) {
		t.Fatalf("collar %s: error %v does not contain %q\n%s", strings.Join(args, " "), err, cause, out)
	}
}

// fixture is one folder made by collar init.
type fixture struct{ dir, config, reader string }

func setup(t *testing.T) fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "collar")
	requireRun(t, "init", dir)
	return fixture{dir, filepath.Join(dir, "collar.json"), filepath.Join(dir, "keys", "reader.token")}
}

func (f fixture) path(parts ...string) string {
	return filepath.Join(append([]string{f.dir}, parts...)...)
}

func (f fixture) bearer(t *testing.T, agent string) string {
	t.Helper()
	raw, err := os.ReadFile(f.path("keys", agent+".token"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func (f fixture) file(t *testing.T, parts ...string) string {
	t.Helper()
	raw, err := os.ReadFile(f.path(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (f fixture) write(t *testing.T, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path(name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) change(t *testing.T, name string, update func(object)) {
	t.Helper()
	var doc object
	if err := json.Unmarshal([]byte(f.file(t, name)), &doc); err != nil {
		t.Fatal(err)
	}
	update(doc)
	f.write(t, name, doc)
}

// configure changes collar.json, and grant changes one agent in policy.json.
func (f fixture) configure(t *testing.T, update func(object)) {
	t.Helper()
	f.change(t, "collar.json", update)
}

func (f fixture) grant(t *testing.T, agent string, fields object) {
	t.Helper()
	f.change(t, "policy.json", func(doc object) {
		row := doc["agents"].(object)[agent].(object)
		for name, value := range fields {
			row[name] = value
		}
	})
}

type result struct {
	IsError    bool
	Content    []struct{ Text string }
	Structured object `json:"structuredContent"`
}

func (r result) text() string {
	var texts []string
	for _, block := range r.Content {
		texts = append(texts, block.Text)
	}
	return strings.Join(texts, "\n")
}

// field follows a path such as "result.sha256" in the structured result.
func (r result) field(path string) any {
	var value any = r.Structured
	for name := range strings.SplitSeq(path, ".") {
		fields, _ := value.(object)
		value = fields[name]
	}
	return value
}

func (r result) string(path string) string { s, _ := r.field(path).(string); return s }

// try runs one tool as the writer, or as the agent that options choose. It can
// run on any goroutine.
func (f fixture) try(t *testing.T, tool string, args any, options ...string) (result, error) {
	var r result
	raw, err := json.Marshal(args)
	if err != nil {
		return r, err
	}
	out, err := run(t, append(append([]string{"call", "--config", f.config}, options...), tool, string(raw))...)
	if json.Unmarshal([]byte(out), &r) != nil || len(r.Content) == 0 {
		return r, fmt.Errorf("%s returned no tool result: %w\n%s", tool, err, out)
	}
	if r.IsError != (err != nil) {
		return r, fmt.Errorf("%s: isError %v does not match the exit status %w", tool, r.IsError, err)
	}
	return r, nil
}

func (f fixture) call(t *testing.T, tool string, args any, options ...string) result {
	t.Helper()
	r, err := f.try(t, tool, args, options...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f fixture) must(t *testing.T, tool string, args any, options ...string) result {
	t.Helper()
	r := f.call(t, tool, args, options...)
	if r.IsError {
		t.Fatalf("%s %v failed: %s", tool, args, r.text())
	}
	return r
}

// refused requires a refusal that names its reason.
func (f fixture) refused(t *testing.T, reason, tool string, args any, options ...string) result {
	t.Helper()
	r := f.call(t, tool, args, options...)
	if !r.IsError || !strings.Contains(r.string("error.message"), reason) {
		t.Fatalf("%s %v: result does not refuse with %q: %s", tool, args, reason, r.text())
	}
	return r
}

// receipt returns the state of one receipt, or "" when the agent has none.
func (f fixture) receipt(t *testing.T, id string, options ...string) string {
	t.Helper()
	r := f.must(t, "connector_action_receipts", object{"action_id": id}, options...)
	receipts := r.field("receipts").([]any)
	if len(receipts) == 0 {
		return ""
	}
	return receipts[0].(object)["state"].(string)
}

// logBuffer collects the diagnostics of a server.
type logBuffer struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

type server struct {
	url  string
	log  *logBuffer
	stop func()
}

func (f fixture) serve(t *testing.T, options ...string) server {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	reader, writer := io.Pipe()
	stopped := make(chan error, 1)
	args := append([]string{"serve", "--config", f.config}, options...)
	if len(options) == 0 || options[0] != "--http" {
		args = append(args, "--http", "127.0.0.1:0")
	}
	go func() {
		err := collar.Run(ctx, args, strings.NewReader(""), io.Discard, writer)
		_ = writer.CloseWithError(errors.Join(err, io.EOF))
		stopped <- err
	}()
	copied := make(chan struct{})
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Errorf("server exit: %v", err)
			}
			<-copied
		case <-time.After(10 * time.Second):
			t.Error("the server did not stop")
		}
	})
	t.Cleanup(stop)
	lines := bufio.NewReader(reader)
	address, err := lines.ReadString('\n')
	if err != nil {
		close(copied)
		t.Fatalf("server startup: %v", err)
	}
	log := &logBuffer{}
	go func() {
		defer close(copied)
		_, _ = io.Copy(log, lines)
	}()
	return server{strings.TrimSpace(address), log, stop}
}

type answer struct {
	status int
	header http.Header
	body   string
}

// direct shows a redirect instead of following it.
var direct = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// request sends one raw HTTP request. An empty header value removes the header.
func request(t *testing.T, method, url, body string, headers map[string]string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for name, value := range headers {
		if name == "Host" {
			req.Host = value
		} else {
			req.Header.Set(name, value)
		}
	}
	resp, err := direct.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{resp.StatusCode, resp.Header, string(raw)}
}

const listTools = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
