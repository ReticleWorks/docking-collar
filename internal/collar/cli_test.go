package collar_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHelpNeverActs(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"init", "--help"}, {"init", "-h"}, {"serve", "--help"}, {"configure", "--help"},
		{"doctor", "--help"}, {"list", "--help"}, {"describe", "--help"}, {"call", "--help"}, {"functions", "--help"}} {
		if out := requireRun(t, args...); !strings.HasPrefix(out, "Usage: collar "+args[0]) {
			t.Errorf("%v printed no usage: %s", args, out)
		}
	}
	entries, err := os.ReadDir(".")
	if err != nil || len(entries) != 0 {
		t.Fatalf("asking for help created %v (%v)", entries, err)
	}
	for _, name := range []string{"version", "--version"} {
		if out := requireRun(t, name); !strings.HasPrefix(out, "collar ") {
			t.Errorf("%s printed %q", name, out)
		}
	}
}

func TestErrorsNameTheCause(t *testing.T) {
	f := setup(t)
	requireFailure(t, "collar init", "doctor", "--config", f.path("missing.json"))
	requireFailure(t, "unknown command", "start")
	requireFailure(t, "file exists", "init", f.dir)
	f.configure(t, func(doc object) {
		doc["messaging"] = object{"nats_url": "nats://127.0.0.1:1", "password_ref": "env:COLLAR_TEST_UNSET"}
	})
	requireFailure(t, "COLLAR_TEST_UNSET is not set", "doctor", "--config", f.config)
	f.configure(t, func(doc object) { delete(doc, "messaging"); delete(doc, "bearer_file") })
	requireFailure(t, "COLLAR_BEARER", "doctor", "--config", f.config)
	f.configure(t, func(doc object) { doc["bearer_file"] = "keys/reader.token"; doc["colour"] = "red" })
	requireFailure(t, "colour", "doctor", "--config", f.config)
	f.configure(t, func(doc object) { delete(doc, "colour"); doc["allowed_origins"] = []string{"https://*.example.com"} })
	requireFailure(t, "allowed_origins", "doctor", "--config", f.config)
	f.configure(t, func(doc object) { delete(doc, "allowed_origins") })
	if err := os.Chmod(f.reader, 0o644); err != nil {
		t.Fatal(err)
	}
	requireFailure(t, "chmod 600", "doctor", "--config", f.config)
	if err := os.Chmod(f.reader, 0o600); err != nil {
		t.Fatal(err)
	}
	f.change(t, "policy.json", func(doc object) { doc["services"] = object{} })
	requireFailure(t, "services", "call", "--config", f.config, "documents_list")
}

func TestBearerOrder(t *testing.T) {
	f := setup(t)
	agent := func(options ...string) string {
		return f.must(t, "connector_capabilities", object{}, options...).string("caller.agent")
	}
	if got := agent(); got != "writer" {
		t.Fatalf("bearer_file selected %q", got)
	}
	t.Setenv("COLLAR_BEARER", f.bearer(t, "reader"))
	if got := agent(); got != "reader" {
		t.Fatalf("COLLAR_BEARER selected %q", got)
	}
	if got := agent("--token-file", f.path("keys", "writer.token")); got != "writer" {
		t.Fatalf("--token-file selected %q", got)
	}
}

func TestDoctor(t *testing.T) {
	f := setup(t)
	check := func(config string, options ...string) object {
		t.Helper()
		var report object
		if err := json.Unmarshal([]byte(requireRun(t, append([]string{"doctor", "--config", config}, options...)...)), &report); err != nil {
			t.Fatal(err)
		}
		if report["scope_refused"] != true {
			t.Fatalf("doctor: %v", report)
		}
		return report
	}
	s := f.serve(t)
	for _, options := range [][]string{nil, {"--http", s.url}, {"--track", "documents", "--path", "welcome.txt"}} {
		if report := check(f.config, options...); report["authorized_read"] != true || report["read_recovered"] != true || report["agent"] != "writer" {
			t.Fatalf("doctor %v beside a running server: %v", options, report)
		}
	}
	// Reads work beside the server too, and a write says who holds the receipts.
	f.must(t, "documents_read", object{"path": "welcome.txt"})
	f.refused(t, "--http", "workspace_write_file", object{"path": "a.txt", "content": "a"})
	requireFailure(t, "another collar process", "serve", "--config", f.config, "--stdio")
	s.stop()
	f.configure(t, func(doc object) { doc["tracks"] = []any{} })
	if warnings, _ := check(f.config)["warnings"].([]any); len(warnings) != 3 {
		t.Fatalf("doctor without folders: %v", warnings)
	}
}

func TestStartupSummary(t *testing.T) {
	f := setup(t)
	f.grant(t, "reader", object{"services": []string{"weather"}})
	s := f.serve(t)
	f.must(t, "documents_list", object{}, "--http", s.url)
	s.stop()
	for _, want := range []string{"workspace, documents (read-only)", "messaging off", `"weather"`} {
		if !strings.Contains(s.log.String(), want) {
			t.Errorf("the startup summary lacks %q: %s", want, s.log)
		}
	}
}

func TestConfigureClients(t *testing.T) {
	f := setup(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stdio := object{"type": "stdio", "command": exe, "args": []any{"serve", "--stdio", "--config", f.config}}
	remote := object{"type": "http", "url": "http://127.0.0.1:8787/connector/mcp", "headers": object{"Authorization": "Bearer ${COLLAR_BEARER}"}}
	with := func(entry object) object {
		copied := object{"tools": []any{"*"}}
		for name, value := range entry {
			copied[name] = value
		}
		return copied
	}
	for _, test := range []struct {
		client, file, initial string
		stdio, http           object
	}{
		{"claude", ".mcp.json", `{"mcpServers":{"other":{"command":"preserved"}}}`, stdio, remote},
		{"vscode", "mcp-config.json", `{"mcpServers":{"other":{"command":"preserved"}}}`, with(stdio), with(remote)},
		{"codex", "config.toml", "[mcp_servers.other]\ncommand = \"preserved\"\n", nil, nil},
	} {
		for _, options := range [][]string{nil, {"--http", "http://127.0.0.1:8787"}} {
			target := filepath.Join(t.TempDir(), test.file)
			read := func() string {
				raw, err := os.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}
			if err := os.WriteFile(target, []byte(test.initial), 0o600); err != nil {
				t.Fatal(err)
			}
			base := append([]string{"configure", "--client", test.client, "--config", f.config, "--file", target}, options...)
			if out := requireRun(t, append(base, "--preview")...); !strings.Contains(out, "docking_collar") || read() != test.initial {
				t.Fatalf("%s preview: %s", test.client, out)
			}
			requireRun(t, append(base, "--apply")...)
			requireRun(t, append(base, "--apply")...)
			applied := read()
			if strings.Count(applied, "docking_collar") != 1 || !strings.Contains(applied, "preserved") {
				t.Fatalf("%s apply: %s", test.client, applied)
			}
			if test.client == "codex" {
				want := "command = "
				if options != nil {
					want = `bearer_token_env_var = "COLLAR_BEARER"`
				}
				if !strings.Contains(applied, want) {
					t.Fatalf("codex entry: %s", applied)
				}
			} else {
				want := test.stdio
				if options != nil {
					want = test.http
				}
				var doc object
				if err := json.Unmarshal([]byte(applied), &doc); err != nil {
					t.Fatal(err)
				}
				if got := doc["mcpServers"].(object)["docking_collar"]; !reflect.DeepEqual(got, any(want)) {
					t.Fatalf("%s entry:\n got %v\nwant %v", test.client, got, want)
				}
			}
			requireRun(t, append(base, "--remove")...)
			if removed := read(); strings.Contains(removed, "docking_collar") || !strings.Contains(removed, "preserved") {
				t.Fatalf("%s remove: %s", test.client, removed)
			}
		}
	}
	fresh := filepath.Join(t.TempDir(), ".mcp.json")
	requireRun(t, "configure", "--client", "claude", "--config", f.config, "--file", fresh, "--apply")
	if raw, err := os.ReadFile(fresh); err != nil || !strings.Contains(string(raw), "docking_collar") {
		t.Fatalf("a new client file was not created: %v", err)
	}
}
