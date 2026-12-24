package collar_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// agent adds an agent with its own key, and returns the option that selects it.
func (f fixture) agent(t *testing.T, name string, row object) []string {
	t.Helper()
	bearer := strings.Repeat(name+"-", 8)
	digest := sha256.Sum256([]byte(bearer))
	f.change(t, "policy.json", func(doc object) {
		doc["agents"].(object)[name] = row
		doc["keys"].(object)[name] = object{"agent": name, "sha256": hex.EncodeToString(digest[:]), "network": "loopback"}
	})
	file := f.path("keys", name+".token")
	if err := os.WriteFile(file, []byte(bearer), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"--token-file", file}
}

// together runs work on count goroutines that start at the same time.
func together(count int, work func(i int)) {
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := range count {
		group.Go(func() {
			<-start
			work(i)
		})
	}
	close(start)
	group.Wait()
}

// settled checks that every record of the receipt log is whole, and returns how
// many writes ended in each state.
func (f fixture) settled(t *testing.T) map[string]int {
	t.Helper()
	open, states := map[string]bool{}, map[string]int{}
	for line := range strings.Lines(f.file(t, "state", "receipts.jsonl")) {
		var record struct {
			ID    string `json:"action_id"`
			State string `json:"state"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil || !strings.HasSuffix(line, "\n") {
			t.Fatalf("a damaged receipt %q: %v", line, err)
		}
		if first := record.State == "PENDING"; first == open[record.ID] {
			t.Fatalf("a receipt out of order: %s", line)
		} else if first {
			open[record.ID] = true
		} else {
			delete(open, record.ID)
			states[record.State]++
		}
	}
	if len(open) != 0 {
		t.Fatalf("%d writes have no outcome", len(open))
	}
	return states
}

func TestAgentsShareOneServer(t *testing.T) {
	const agents, rounds = 6, 4
	f := setup(t)
	options := make([][]string, agents)
	home := func(i int) string { return fmt.Sprintf("agent%d", i) }
	for i := range agents {
		row := object{"tracks": []string{"workspace"}, "path_prefixes": object{"workspace": home(i)}, "writes": []string{"workspace/" + home(i)}}
		if i == 0 {
			row["tracks"] = []string{"workspace", "documents"}
		}
		options[i] = f.agent(t, home(i), row)
	}
	s := f.serve(t)
	ids := make([]string, agents)
	together(agents+1, func(i int) {
		if i == agents { // doctor runs beside the server and its writers
			if out, err := run(t, "doctor", "--config", f.config); err != nil {
				t.Errorf("doctor: %v %s", err, out)
			}
			return
		}
		as := append([]string{"--http", s.url}, options[i]...)
		expect := func(allowed bool, tool string, args object) result {
			r, err := f.try(t, tool, args, as...)
			if err != nil || r.IsError == allowed {
				t.Errorf("%s: %s %v: allowed %v: %v %s", home(i), tool, args, !r.IsError, err, r.text())
			}
			return r
		}
		if got := expect(true, "connector_capabilities", object{}).string("caller.agent"); got != home(i) {
			t.Errorf("the key of %s acts as %q", home(i), got)
		}
		for round := range rounds {
			file := fmt.Sprintf("%s/%d.txt", home(i), round)
			ids[i] = expect(true, "workspace_write_file", object{"path": file, "content": file}).string("action_id")
			if got := expect(true, "workspace_read", object{"path": file}).text(); !strings.Contains(got, file) {
				t.Errorf("%s read %q", file, got)
			}
			other := home((i+1)%agents) + "/0.txt"
			expect(false, "workspace_write_file", object{"path": other, "content": "x"})
			expect(false, "workspace_read", object{"path": other})
			expect(i == 0, "documents_read", object{"path": "welcome.txt"})
		}
	})
	if states := f.settled(t); states["OBSERVED"] != agents*rounds || len(states) != 1 {
		t.Fatalf("receipts: %v", states)
	}
	for i := range agents {
		if state := f.receipt(t, ids[i], options[i]...); state != "OBSERVED" {
			t.Errorf("%s has the receipt state %q", home(i), state)
		}
		if state := f.receipt(t, ids[i], options[(i+1)%agents]...); state != "" {
			t.Errorf("another agent can see the receipt of %s", home(i))
		}
	}
}

// Two servers and local commands share one folder and one receipt store. Each
// opens the files itself, as separate processes do.
func TestServersShareReceiptsAndFolders(t *testing.T) {
	const writers = 12
	f := setup(t)
	routes := [][]string{{"--http", f.serve(t).url}, {"--http", f.serve(t).url}, nil}
	base := f.must(t, "workspace_write_file", object{"path": "shared.txt", "content": "base"})
	results := make([]result, writers)
	together(writers, func(i int) {
		var err error
		results[i], err = f.try(t, "workspace_write_file", object{"path": "shared.txt", "content": fmt.Sprintf("writer %d", i),
			"expected_sha256": base.string("result.sha256")}, routes[i%len(routes)]...)
		if err != nil || results[i].IsError && !strings.Contains(results[i].text(), "sha256") {
			t.Errorf("writer %d: %v %s", i, err, results[i].text())
		}
	})
	won := slices.IndexFunc(results, func(r result) bool { return !r.IsError })
	if won < 0 || slices.ContainsFunc(results[won+1:], func(r result) bool { return !r.IsError }) {
		t.Fatalf("expected_sha256 did not admit exactly one writer: %v", results)
	}
	if got := f.file(t, "workspace", "shared.txt"); got != fmt.Sprintf("writer %d", won) {
		t.Fatalf("the file holds %q, but writer %d won", got, won)
	}

	together(writers, func(i int) {
		r, err := f.try(t, "workspace_append_file", object{"path": "log.txt", "content": fmt.Sprintf("line %d\n", i)}, routes[i%len(routes)]...)
		if err != nil || r.IsError {
			t.Errorf("append %d: %v %s", i, err, r.text())
		}
	})
	if got := strings.Count(f.file(t, "workspace", "log.txt"), "line "); got != writers {
		t.Fatalf("%d of %d appends survived", got, writers)
	}

	// The same operation_id runs once, whichever process gets it.
	together(writers, func(i int) {
		r, err := f.try(t, "workspace_append_file", object{"path": "once.txt", "content": "once\n", "operation_id": "one"}, routes[i%len(routes)]...)
		if err != nil || r.IsError {
			t.Errorf("repeat %d: %v %s", i, err, r.text())
		}
	})
	if got := f.file(t, "workspace", "once.txt"); got != "once\n" {
		t.Fatalf("an operation_id ran more than once: %q", got)
	}
	if states := f.settled(t); states["OBSERVED"] != 1+1+writers+1 {
		t.Fatalf("receipts: %v", states)
	}
	// A server sees a receipt that another process wrote.
	if state := f.receipt(t, base.string("action_id"), routes[0]...); state != "OBSERVED" {
		t.Fatalf("the server has the receipt state %q", state)
	}
}

func TestBusyFolderIsNotAnUnknownOutcome(t *testing.T) {
	f := setup(t)
	here := []string{"--http", f.serve(t).url}
	f.must(t, "workspace_write_file", object{"path": "a.txt", "content": "before"}, here...)
	locks, err := filepath.Glob(f.path("state", "folder-*.lock"))
	if err != nil || len(locks) != 1 {
		t.Fatalf("the folder locks: %v %v", locks, err)
	}
	other, err := os.Open(locks[0])
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	late := object{"path": "a.txt", "content": "after", "operation_id": "late"}
	got := f.refused(t, "Nothing changed", "workspace_write_file", late, here...)
	if got.string("error.code") != "CALL_RETRY" || got.field("error.retryable") != true {
		t.Fatalf("a busy folder: %v", got.Structured)
	}
	if content := f.file(t, "workspace", "a.txt"); content != "before" {
		t.Fatalf("a busy call wrote %q", content)
	}
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	f.must(t, "workspace_write_file", late, here...)
	if content := f.file(t, "workspace", "a.txt"); content != "after" {
		t.Fatalf("the repeat wrote %q", content)
	}
}

func TestWritableFoldersMayNotOverlap(t *testing.T) {
	f := setup(t)
	folders := func(readOnly bool) {
		f.configure(t, func(doc object) {
			doc["tracks"] = []object{{"name": "workspace", "root": "workspace"}, {"name": "notes", "root": "workspace/notes", "read_only": readOnly}}
		})
	}
	if err := os.Mkdir(f.path("workspace", "notes"), 0o700); err != nil {
		t.Fatal(err)
	}
	folders(false)
	requireFailure(t, "overlap", "list", "--config", f.config)
	folders(true)
	requireRun(t, "list", "--config", f.config)
}
