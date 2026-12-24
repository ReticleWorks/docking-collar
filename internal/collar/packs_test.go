package collar_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ReticleWorks/docking-collar/internal/mailbox/natstest"
)

// packs is the folder of published packs. Every test below installs them with
// packs/install.sh, as a user does.
var packs = filepath.Join("..", "..", "packs")

type packRoute struct {
	Name, Operation, Effect string
}

func readPack(t *testing.T, into any, parts ...string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{packs}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%v: %v", parts, err)
	}
}

func packNames(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(packs, "*", "policy.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no packs in %s: %v", packs, err)
	}
	var names []string
	for _, file := range files {
		names = append(names, filepath.Base(filepath.Dir(file)))
	}
	return names
}

// installer runs packs/install.sh and returns what it prints.
func (f fixture) installer(t *testing.T, pack string, agent ...string) (string, error) {
	t.Helper()
	for _, tool := range []string{"sh", "jq", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("packs/install.sh needs %s", tool)
		}
	}
	args := append([]string{filepath.Join(packs, "install.sh"), pack, f.dir}, agent...)
	out, err := exec.CommandContext(t.Context(), "sh", args...).CombinedOutput()
	return string(out), err
}

func (f fixture) install(t *testing.T, pack string, agent ...string) string {
	t.Helper()
	out, err := f.installer(t, pack, agent...)
	if err != nil {
		t.Fatalf("install %s: %v\n%s", pack, err, out)
	}
	return out
}

// as gives the options for a call by one agent.
func (f fixture) as(agent string) []string {
	return []string{"--token-file", f.path("keys", agent+".token")}
}

// All packs load together, unchanged, and the doctor has nothing to report.
func TestPacksLoadTogether(t *testing.T) {
	f := setup(t)
	for _, pack := range packNames(t) {
		f.install(t, pack)
		f.install(t, pack) // a second run changes nothing
	}
	if out := requireRun(t, "doctor", "--config", f.config); strings.Contains(out, "does not configure") {
		t.Errorf("a pack grants something that it does not configure: %s", out)
	}
	listed := requireRun(t, "list", "--config", f.config)
	for _, tool := range []string{"github_list_issues", "svc_deepwiki_ask_wiki_question", "vault_read", "agent_message_send"} {
		if !strings.Contains(listed, tool) {
			t.Errorf("writer has no %s", tool)
		}
	}
	for _, tool := range []string{"github_create_issue", "asana_delete_task", "sources_write_file"} {
		if strings.Contains(listed, tool) {
			t.Errorf("the starter policies offer %s", tool)
		}
	}
}

// Every operation of every pack: a read works at once, a write needs a grant,
// and a destructive operation needs a grant by name. Each request that leaves
// is the one in testdata/calls.json.
func TestPackOperations(t *testing.T) {
	type wire struct {
		Method, Path string
		Query        map[string]string
		Body         any
	}
	var calls []struct {
		Tool    string
		Args    object
		Request wire
	}
	readPack(t, &calls, "testdata", "calls.json")
	tested := 0
	for _, pack := range packNames(t) {
		var config struct {
			Files []string `json:"http_services"`
		}
		readPack(t, &config, pack, "config.json")
		if len(config.Files) == 0 {
			continue
		}
		t.Run(pack, func(t *testing.T) {
			var mu sync.Mutex
			var received []wire
			web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got := wire{Method: r.Method, Path: r.URL.Path}
				for name, values := range r.URL.Query() {
					if got.Query == nil {
						got.Query = map[string]string{}
					}
					got.Query[name] = strings.Join(values, "&")
				}
				if raw, _ := io.ReadAll(r.Body); len(raw) > 0 && json.Unmarshal(raw, &got.Body) != nil {
					got.Body = "not JSON: " + string(raw)
				}
				mu.Lock()
				received = append(received, got)
				mu.Unlock()
				_, _ = io.WriteString(w, `{"data":{"ok":true}}`)
			}))
			t.Cleanup(web.Close)

			f := setup(t)
			f.install(t, pack)
			routes, services := map[string]packRoute{}, map[string]string{}
			for _, file := range config.Files {
				// Only the address and the login change: a credential needs HTTPS.
				f.change(t, file, func(doc object) {
					provider := doc["provider"].(object)
					for _, name := range []string{"credential", "credential_header", "credential_prefix"} {
						delete(provider, name)
					}
					provider["origin"], provider["public"], provider["allow_http"] = web.URL, true, true
					provider["bounds"].(object)["requests_per_minute"] = 6000
				})
				var catalog struct {
					Provider struct{ ID string }
					Routes   []packRoute
				}
				readPack(t, &catalog, pack, file)
				for _, route := range catalog.Routes {
					routes[route.Name], services[route.Name] = route, catalog.Provider.ID
				}
			}
			s := f.serve(t)
			var granted []string
			grant := func(more ...string) {
				granted = append(granted, more...)
				f.grant(t, "writer", object{"service_writes": granted})
			}
			var policy struct {
				Agents map[string]struct {
					Writes []string `json:"service_writes"`
				}
			}
			readPack(t, &policy, pack, "policy.json")
			starter := policy.Agents["writer"].Writes
			take := func() []wire {
				mu.Lock()
				defer mu.Unlock()
				got := received
				received = nil
				return got
			}
			check := func(effect string, allowed bool) {
				t.Helper()
				for _, call := range calls {
					route, ok := routes[call.Tool]
					name := services[call.Tool] + "/" + route.Operation
					if !ok || route.Effect != effect || !allowed && slices.Contains(starter, name) {
						continue
					}
					if !allowed {
						f.refused(t, `"`+name+`" in its service_writes`, call.Tool, call.Args, "--http", s.url)
						if sent := take(); len(sent) != 0 {
							t.Errorf("%s was refused, but the service received %v", call.Tool, sent)
						}
						continue
					}
					got := f.must(t, call.Tool, call.Args, "--http", s.url)
					if effect != "read" && got.string("action_id") == "" {
						t.Errorf("%s left no receipt", call.Tool)
					}
					if sent := take(); !reflect.DeepEqual(sent, []wire{call.Request}) {
						t.Errorf("%s sent\n%v, want\n%v", call.Tool, sent, call.Request)
					}
					tested++
				}
			}
			check("read", true)
			check("write", false)
			check("destructive", false)
			grant(starter...)
			for _, service := range services {
				if !slices.Contains(granted, service) {
					grant(service)
				}
			}
			check("write", true)
			check("destructive", false)
			for tool, route := range routes {
				if route.Effect == "destructive" {
					grant(services[tool] + "/" + route.Operation)
				}
			}
			check("destructive", true)
		})
	}
	if tested != len(calls) {
		t.Errorf("testdata/calls.json has %d calls, and %d were tested", len(calls), tested)
	}
}

// Every operation has an example call.
func TestPackCoverage(t *testing.T) {
	var calls []struct{ Tool string }
	readPack(t, &calls, "testdata", "calls.json")
	examples := map[string]int{}
	for _, call := range calls {
		examples[call.Tool]++
	}
	files, err := filepath.Glob(filepath.Join(packs, "*", "*.catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		var catalog struct{ Routes []packRoute }
		readPack(t, &catalog, filepath.Base(filepath.Dir(file)), filepath.Base(file))
		for _, route := range catalog.Routes {
			if examples[route.Name] != 1 {
				t.Errorf("%s has %d example calls, want 1", route.Name, examples[route.Name])
			}
		}
	}
}

// The installer refuses what would leave the folder or widen a grant, and says why.
func TestPackInstaller(t *testing.T) {
	refused := func(t *testing.T, f fixture, reason, pack string, agent ...string) {
		t.Helper()
		config, policy := f.file(t, "collar.json"), f.file(t, "policy.json")
		if out, err := f.installer(t, pack, agent...); err == nil || !strings.Contains(out, reason) {
			t.Errorf("install %s %v: error %v, want one with %q: %s", pack, agent, err, reason, out)
		}
		if f.file(t, "collar.json") != config || f.file(t, "policy.json") != policy {
			t.Errorf("install %s %v was refused and changed the configuration", pack, agent)
		}
	}
	t.Run("names", func(t *testing.T) {
		f := setup(t)
		refused(t, f, "invalid name", "../packs/github")
		for _, agent := range []string{"../../escaped", "a b", "a\nb"} {
			refused(t, f, "invalid name", "github", agent)
		}
	})
	t.Run("a service that is already connected", func(t *testing.T) {
		f := setup(t)
		raw, err := os.ReadFile(filepath.Join(packs, "..", "catalog.example.json"))
		if err != nil {
			t.Fatal(err)
		}
		f.write(t, "mine.json", json.RawMessage(raw))
		f.configure(t, func(doc object) { doc["http_services"] = []string{"mine.json"} })
		if out := f.install(t, "github"); !strings.Contains(out, "mine.json, which already connects github") {
			t.Errorf("no word about the catalog that stays: %s", out)
		}
		if listed := requireRun(t, "list", "--config", f.config); !strings.Contains(listed, "github_list_issues") {
			t.Errorf("writer cannot use the catalog that stays: %s", listed)
		}
	})
	t.Run("an MCP service with the same name", func(t *testing.T) {
		f := setup(t)
		f.configure(t, func(doc object) {
			doc["mcp_services"] = []object{{"name": "github", "url": "https://mcp.example.com/mcp", "tools": object{}}}
		})
		refused(t, f, "named github", "github")
	})
	t.Run("another folder with the same name", func(t *testing.T) {
		f := setup(t)
		f.configure(t, func(doc object) {
			doc["tracks"] = append(doc["tracks"].([]any), object{"name": "memory", "root": t.TempDir()})
		})
		refused(t, f, "memory", "shared-memory")
		f.grant(t, "reader", object{"tracks": []string{"memory"}})
		f.grant(t, "writer", object{"tracks": []string{"memory"}})
		refused(t, f, "memory", "shared-memory") // reading is not writing
		f.grant(t, "writer", object{"writes": []string{"memory"}})
		f.install(t, "shared-memory")
	})
	t.Run("the grants of writer for reader", func(t *testing.T) {
		f := setup(t)
		f.install(t, "shared-memory", "reader")
		f.must(t, "memory_write_file", object{"path": "a.md", "content": "x"}, f.as("reader")...)
		f.refused(t, "memory", "memory_write_file", object{"path": "a.md", "content": "x"})
	})
}

func TestFolderPacks(t *testing.T) {
	const own = "cover only"
	for _, test := range []struct {
		pack, agent, tool, path string
		reason                  string // empty when the call must work
	}{
		{"obsidian", "writer", "vault_append_file", "Daily/2027-01-15.md", ""},
		{"obsidian", "writer", "vault_write_file", "Drafts/a.md", ""},
		{"obsidian", "writer", "vault_write_file", "Projects/a.md", own},
		{"obsidian", "writer", "vault_read", ".obsidian/app.json", "exclude"},
		{"docs-output", "writer", "output_write_file", "agent/a.md", ""},
		{"docs-output", "writer", "output_write_file", "a.md", own},
		{"docs-output", "writer", "docs_read", "private/a.md", "exclude"},
		{"docs-output", "writer", "docs_write_file", "a.md", "unavailable"},
		{"research-workspace", "writer", "notes_write_file", "a.md", ""},
		{"research-workspace", "writer", "notes_write_file", "archive/a.md", "protected"},
		{"research-workspace", "writer", "sources_write_file", "a.md", "unavailable"},
		{"research-workspace", "reader", "drafts_write_file", "a.md", `"drafts" in its writes`},
		{"shared-memory", "writer", "memory_write_file", "decisions/a.md", ""},
		{"shared-memory", "writer", "memory_write_file", "archive/a.md", "protected"},
		{"shared-memory", "reader", "memory_write_file", "a.md", `"memory" in its writes`},
	} {
		t.Run(test.pack+"/"+test.agent+"/"+test.tool+"/"+test.path, func(t *testing.T) {
			f := setup(t)
			f.install(t, test.pack)
			args := object{"path": test.path}
			if !strings.HasSuffix(test.tool, "_read") {
				args["content"] = "Text\n"
			}
			got := f.call(t, test.tool, args, f.as(test.agent)...)
			if test.reason == "" {
				if got.IsError {
					t.Fatalf("refused: %s", got.text())
				}
				// The next write must know the version that it replaces.
				args["expected_sha256"] = got.string("result.sha256")
				args["path"] = test.path
				f.must(t, strings.Replace(test.tool, "append", "write", 1), args, f.as(test.agent)...)
				args["content"], args["expected_sha256"] = "Newer\n", strings.Repeat("0", 64)
				f.refused(t, "sha256", strings.Replace(test.tool, "append", "write", 1), args, f.as(test.agent)...)
			} else if !got.IsError || !strings.Contains(got.text(), test.reason) {
				t.Fatalf("want a refusal with %q: %s", test.reason, got.text())
			}
		})
	}
}

// One run of the research workflow: each role writes only its own folder, and
// the report goes from request to accepted review.
func TestResearchWorkflowPack(t *testing.T) {
	port := natstest.FreePort(t)
	natstest.StartServer(t, port, t.TempDir())
	f := setup(t)
	f.install(t, "research-workflows")
	f.configure(t, func(doc object) {
		messaging := doc["messaging"].(object)
		messaging["nats_url"] = strings.Replace(messaging["nats_url"].(string), "4222", strconv.Itoa(port), 1)
	})
	s := f.serve(t)
	as := func(agent string) []string { return append(f.as(agent), "--http", s.url) }
	folders := map[string]string{"coordinator": "runs", "researcher": "findings", "reviewer": "reviews"}
	for agent := range folders {
		for owner, folder := range folders {
			args := object{"path": "r1/" + agent + ".md", "content": "x"}
			if agent == owner {
				f.must(t, folder+"_write_file", args, as(agent)...)
			} else {
				f.refused(t, `"`+folder+`" in its writes`, folder+"_write_file", args, as(agent)...)
			}
		}
	}
	var manifest object
	readPack(t, &manifest, "research-workflows", "manifest.example.json")
	save := func(status string, expected any) string {
		t.Helper()
		manifest["status"] = status
		raw, _ := json.Marshal(manifest)
		args := object{"path": "r1/manifest.json", "content": string(raw)}
		if expected != nil {
			args["expected_sha256"] = expected
		}
		return f.must(t, "runs_write_file", args, as("coordinator")...).string("result.sha256")
	}
	ask := func(agent, key, status string) {
		t.Helper()
		id := f.must(t, "agent_message_send", object{"to": agent, "subject": key, "body": "See runs/r1.", "request_key": key}, as("coordinator")...).field("message_id")
		pending := f.must(t, "agent_message_wait", object{"timeout_seconds": 5}, as(agent)...).messages()
		if len(pending) != 1 || pending[0].(object)["message_id"] != id {
			t.Fatalf("%s waits for: %v", agent, pending)
		}
		f.must(t, "runs_read", object{"path": "r1/manifest.json"}, as(agent)...)
		f.must(t, "agent_message_reply", object{"message_id": id, "status": status, "note": "See my folder."}, as(agent)...)
	}
	version := save("researching", nil)
	ask("researcher", "r1/research-1", "done")
	next := save("in_review", version)
	f.refused(t, "sha256", "runs_write_file", object{"path": "r1/manifest.json", "content": "{}", "expected_sha256": version}, as("coordinator")...)
	ask("reviewer", "r1/review-1", "rejected")
	ask("reviewer", "r1/review-2", "done")
	save("accepted", next)
}
