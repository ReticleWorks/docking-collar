package collar_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEveryFileTool(t *testing.T) {
	f := setup(t)
	sum := func(r result) string { return r.string("result.sha256") }
	first := f.must(t, "workspace_write_file", object{"path": "notes/a.txt", "content": "one\n"})
	if f.receipt(t, first.string("action_id")) != "OBSERVED" {
		t.Fatal("a write left no receipt")
	}
	f.refused(t, "sha256", "workspace_append_file", object{"path": "notes/a.txt", "content": "x", "expected_sha256": strings.Repeat("0", 64)})
	second := f.must(t, "workspace_append_file", object{"path": "notes/a.txt", "content": "two\n", "expected_sha256": sum(first)})
	edit := object{"path": "notes/a.txt", "edits": []object{{"oldText": "two", "newText": "2"}}, "dryRun": true}
	preview := f.must(t, "workspace_edit_file", edit)
	if got := f.file(t, "workspace", "notes", "a.txt"); got != "one\ntwo\n" {
		t.Fatalf("a dry run changed the file: %q", got)
	}
	edit["dryRun"], edit["expected_sha256"] = false, sum(second)
	if done := f.must(t, "workspace_edit_file", edit); sum(done) != sum(preview) {
		t.Fatal("the dry run predicted another result")
	}
	f.refused(t, "sha256", "workspace_upload_file", object{"path": "notes/a.txt", "content_base64": "AAE=", "expected_sha256": sum(first)})
	f.must(t, "workspace_upload_file", object{"path": "b.bin", "content_base64": base64.StdEncoding.EncodeToString([]byte{0, 1, 255})})
	f.refused(t, "sha256", "workspace_write_files", object{"files": []object{
		{"path": "c.txt", "content": "c"}, {"path": "notes/a.txt", "content": "x", "expected_sha256": sum(first)}}})
	if _, err := os.Stat(f.path("workspace", "c.txt")); !os.IsNotExist(err) {
		t.Fatal("a refused batch wrote a file")
	}
	f.must(t, "workspace_write_files", object{"files": []object{{"path": "c.txt", "content": "c"}, {"path": "deep/er/d.txt", "content": "d"}}})
	f.must(t, "workspace_make_dir", object{"path": "empty/inner"})
	f.must(t, "workspace_copy_file", object{"source": "c.txt", "destination": "empty/c.txt"})
	f.refused(t, "already exists", "workspace_move_file", object{"source": "c.txt", "destination": "empty/c.txt"})
	f.must(t, "workspace_move_file", object{"source": "c.txt", "destination": "empty/moved.txt"})
	f.must(t, "workspace_move_dir", object{"source": "empty", "destination": "full"})

	if got := f.must(t, "workspace_read", object{"path": "notes/a.txt"}).text(); !strings.Contains(got, "one\n2\n") {
		t.Fatalf("read: %s", got)
	}
	if got := f.must(t, "workspace_read_binary", object{"path": "b.bin", "offset": 1}); got.string("content_base64") != "Af8=" || got.field("eof") != true {
		t.Fatalf("read_binary: %v", got.Structured)
	}
	if got := f.must(t, "workspace_read_files", object{"paths": []string{"full/c.txt", "missing"}}).text(); !strings.Contains(got, "File not found.") {
		t.Fatalf("read_files: %s", got)
	}
	if got := f.must(t, "workspace_list", object{"path": "full"}); len(got.field("entries").([]any)) != 3 {
		t.Fatalf("list: %v", got.Structured)
	}
	if got := f.must(t, "workspace_info", object{"path": "deep/er/d.txt"}); got.field("exists") != true || got.field("size") != 1.0 {
		t.Fatalf("info: %v", got.Structured)
	}
	page := f.must(t, "workspace_search", object{"pattern": "*.txt", "limit": 2})
	rest := f.must(t, "workspace_search", object{"pattern": "*.txt", "continuation": page.string("continuation")})
	found := fmt.Sprint(append(page.field("paths").([]any), rest.field("paths").([]any)...))
	if found != "[deep/er/d.txt full/c.txt full/moved.txt notes/a.txt]" {
		t.Fatalf("search: %s", found)
	}
	f.must(t, "fs_write", object{"track": "workspace", "path": "alias.txt", "content": "x"})
	f.must(t, "fs_read", object{"track": "workspace", "path": "alias.txt"})
	entries, err := os.ReadDir(f.path("workspace"))
	if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), ".") }) {
		t.Fatalf("staged files remain: %v %v", entries, err)
	}
}

func TestFileBoundaries(t *testing.T) {
	f := setup(t)
	f.configure(t, func(doc object) { doc["tracks"].([]any)[0].(object)["protected_prefixes"] = []string{"hold"} })
	if err := os.Symlink(f.path("policy.json"), f.path("workspace", "link")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ reason, tool, path string }{
		{"leaves the folder", "workspace_write_file", "../policy.json"},
		{"symbolic link", "workspace_write_file", "link"},
		{"protected", "workspace_write_file", "HOLD/a.txt"},
		{"leaves the folder", "workspace_read", "../policy.json"},
		{"symbolic link", "workspace_read", "link"},
	} {
		args := object{"path": test.path}
		if strings.Contains(test.tool, "write") {
			args["content"] = "x"
		}
		f.refused(t, test.reason, test.tool, args)
	}
	denied := f.refused(t, `"workspace" in its writes`, "workspace_write_file", object{"path": "a", "content": "x"}, "--token-file", f.reader)
	id := denied.string("error.action_id")
	if state := f.receipt(t, id, "--token-file", f.reader); state != "REFUSED" {
		t.Fatalf("a denied write has the receipt state %q", state)
	}
	if state := f.receipt(t, id); state != "" {
		t.Fatal("an agent can see the receipt of another")
	}
	f.grant(t, "writer", object{"path_prefixes": object{"workspace": "team"}, "exclude_paths": []string{"workspace/team/private"},
		"writes": []any{"workspace/team/open", object{"path": "workspace/team/late", "until": "2020-01-01"}}})
	f.must(t, "workspace_write_file", object{"path": "team/open/a.txt", "content": "x"})
	f.refused(t, "cover only: workspace/team/open", "workspace_write_file", object{"path": "team/late/a.txt", "content": "x"})
	f.refused(t, "excludes this path", "workspace_read", object{"path": "team/private/a.txt"})
	f.refused(t, "excludes this path", "workspace_read", object{"path": "other/a.txt"})
}

func TestRepeatedOperationRunsOnce(t *testing.T) {
	f := setup(t)
	args := object{"path": "log.txt", "content": "line\n", "operation_id": "append-1"}
	s := f.serve(t)
	first := f.must(t, "workspace_append_file", args, "--http", s.url)
	s.stop()
	s = f.serve(t)
	again := f.must(t, "workspace_append_file", args, "--http", s.url)
	if again.string("state") != "OBSERVED" || again.string("action_id") != first.string("action_id") {
		t.Fatalf("a repeat after a restart: %v", again.Structured)
	}
	if got := f.file(t, "workspace", "log.txt"); got != "line\n" {
		t.Fatalf("the repeat wrote again: %q", got)
	}
	args["content"] = "other\n"
	f.refused(t, "already used for a different call", "workspace_append_file", args, "--http", s.url)
}

// receipts fills the receipt log as earlier processes would have left it.
func (f fixture) receipts(t *testing.T, states func(i int) []string, count int) {
	t.Helper()
	var log strings.Builder
	encoder := json.NewEncoder(&log)
	for i := range count {
		for _, state := range states(i) {
			_ = encoder.Encode(object{"action_id": fmt.Sprintf("old-%d", i), "actor": "writer", "tool": "workspace_write_file",
				"intent_sha256": strings.Repeat("a", 64), "state": state, "time": time.Now().UTC().Format(time.RFC3339Nano)})
		}
	}
	if err := os.WriteFile(f.path("state", "receipts.jsonl"), []byte(log.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReceiptStoreLimits(t *testing.T) {
	f := setup(t)
	f.receipts(t, func(int) []string { return []string{"PENDING"} }, 1)
	if state := f.receipt(t, "old-0"); state != "UNKNOWN" {
		t.Fatalf("an interrupted write has the receipt state %q", state)
	}
	f.receipts(t, func(int) []string { return []string{"PENDING", "OBSERVED"} }, 10000)
	f.refused(t, "receipt store is full", "workspace_write_file", object{"path": "a.txt", "content": "x"})
	if _, err := os.Stat(f.path("workspace", "a.txt")); !os.IsNotExist(err) {
		t.Fatal("a write ran without a receipt")
	}
}

func TestCustomFolderNames(t *testing.T) {
	f := setup(t)
	f.configure(t, func(doc object) {
		doc["tracks"] = []object{{"name": "research_notes", "root": "documents"}, {"name": "x1", "root": "workspace"}}
	})
	f.grant(t, "writer", object{"tracks": []string{"research_notes", "x1"}, "writes": []string{"x1"}})
	compact := requireRun(t, "list", "--config", f.config, "--compact")
	type listedTool struct {
		Name        string
		InputSchema struct {
			Properties map[string]struct{ Enum []string }
		}
	}
	var listed struct{ Tools []listedTool }
	if err := json.Unmarshal([]byte(compact), &listed); err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(listed.Tools, func(tool listedTool) bool { return tool.Name == "files_call" })
	if index < 0 {
		t.Fatalf("compact mode offers no files_call: %s", compact)
	}
	names := listed.Tools[index].InputSchema.Properties["name"].Enum
	for _, name := range []string{"research_notes_read", "x1_write_file"} {
		if !slices.Contains(names, name) {
			t.Errorf("files_call does not offer %s: %v", name, names)
		}
	}
	f.must(t, "files_call", object{"name": "research_notes_read", "arguments": object{"path": "welcome.txt"}}, "--compact")
	s := f.serve(t)
	got := request(t, "POST", s.url, listTools, map[string]string{"Authorization": "Bearer " + f.bearer(t, "writer"), "X-Agent-Profile": "files"})
	if got.status != 200 || !strings.Contains(got.body, `"research_notes_read"`) || !strings.Contains(got.body, `"x1_write_file"`) {
		t.Fatalf("the files profile: %d %s", got.status, got.body)
	}
	requireFailure(t, "has no folder", "doctor", "--config", f.config, "--track", "documents")
}
