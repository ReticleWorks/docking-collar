package collar_test

import (
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	download = "file_transfer_download"
	upload   = "file_transfer_upload"
)

func TestFileTransfers(t *testing.T) {
	f := setup(t)
	s := f.serve(t)
	here := []string{"--http", s.url}
	content := strings.Repeat("\x00\xff binary \n", 200_000) // more than one message can hold
	link := func(tool string, args object) result {
		t.Helper()
		r := f.must(t, tool, args, here...)
		if !strings.HasPrefix(r.string("url"), strings.TrimSuffix(s.url, "/connector/mcp")+"/transfers/") {
			t.Fatalf("the link is %q", r.string("url"))
		}
		return r
	}
	up := link(upload, object{"track": "workspace", "path": "new/data.bin"})
	if got := request(t, "GET", up.string("url"), "", nil); got.status != 404 {
		t.Fatalf("an upload link answers GET with %d", got.status)
	}
	if got := request(t, "PUT", up.string("url"), content, nil); got.status != 200 || !strings.Contains(got.body, up.string("action_id")) {
		t.Fatalf("upload: %d %s", got.status, got.body)
	}
	if f.file(t, "workspace", "new", "data.bin") != content {
		t.Fatal("the upload changed the content")
	}
	written := f.file(t, "state", "receipts.jsonl")
	down := link(download, object{"track": "workspace", "path": "new/data.bin"})
	if down.field("size") != float64(len(content)) {
		t.Fatalf("size: %v", down.Structured)
	}
	if state := f.receipt(t, down.string("action_id"), here...); state != "" {
		t.Fatalf("an unused link has the receipt state %q", state)
	}
	var served atomic.Int32
	together(8, func(int) {
		resp, err := direct.Get(down.string("url"))
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			served.Add(1)
		}
	})
	if served.Load() != 1 {
		t.Fatalf("one link served %d downloads", served.Load())
	}
	down = link(download, object{"track": "workspace", "path": "new/data.bin"})
	got := request(t, "GET", down.string("url"), "", nil)
	if got.status != 200 || got.body != content || !strings.Contains(got.header.Get("Content-Disposition"), "data.bin") {
		t.Fatalf("download: %d, %d bytes, %v", got.status, len(got.body), got.header)
	}
	for method, used := range map[string]result{"PUT": up, "GET": down} {
		if got := request(t, method, used.string("url"), "again", nil); got.status != 404 {
			t.Errorf("a used link answers %s with %d", method, got.status)
		}
		// The receipt of a download follows its last byte.
		for tries := 0; f.receipt(t, used.string("action_id"), here...) != "OBSERVED"; tries++ {
			if tries == 50 {
				t.Fatalf("the receipt of %s is not OBSERVED", method)
			}
			time.Sleep(100 * time.Millisecond)
		}
		token := used.string("url")[strings.LastIndex(used.string("url"), "/")+1:]
		if len(token) != 43 || strings.Contains(s.log.String()+written+f.file(t, "state", "denials.jsonl"), token) {
			t.Error("a ticket is short, or it was logged")
		}
	}
	if f.file(t, "state", "receipts.jsonl") != written {
		t.Error("downloads use up the receipts of writes")
	}
	if tools := requireRun(t, "list", "--config", f.config); strings.Contains(tools, "file_transfer") {
		t.Error("a command without a server offers links")
	}
}

func TestTransferRefusals(t *testing.T) {
	f := setup(t)
	f.configure(t, func(doc object) { doc["transfers"] = object{"max_bytes": 1000, "max_seconds": 60} })
	if err := os.Symlink(f.path("policy.json"), f.path("workspace", "link")); err != nil {
		t.Fatal(err)
	}
	s := f.serve(t)
	here := []string{"--http", s.url}
	reader := append([]string{"--token-file", f.reader}, here...)

	denied := f.refused(t, `"workspace" in its writes`, upload, object{"track": "workspace", "path": "a"}, reader...)
	if state := f.receipt(t, denied.string("error.action_id"), reader...); state != "REFUSED" {
		t.Errorf("a denied upload has the receipt state %q", state)
	}
	f.refused(t, `"workspace" in its tracks`, download, object{"track": "workspace", "path": "a"}, reader...)
	f.must(t, download, object{"track": "documents", "path": "welcome.txt"}, reader...)
	f.refused(t, "allow this operation", upload, object{"track": "documents", "path": "a"}, here...)
	f.refused(t, "leaves the folder", upload, object{"track": "workspace", "path": "../policy.json"}, here...)
	f.refused(t, "leaves the folder", download, object{"track": "workspace", "path": "../policy.json"}, here...)
	f.refused(t, "symbolic link", download, object{"track": "workspace", "path": "link"}, here...)
	f.refused(t, "not found", download, object{"track": "workspace", "path": "missing"}, here...)
	f.refused(t, "1 to 60", upload, object{"track": "workspace", "path": "a", "expires_seconds": 61}, here...)

	before := f.must(t, "workspace_write_file", object{"path": "a.txt", "content": "before"}, here...).string("result.sha256")
	target := object{"track": "workspace", "path": "a.txt", "expected_sha256": before}
	// put uses a new link, which must fail, leave a receipt and change nothing.
	put := func(name string, args object, body string, status int, meanwhile func()) {
		t.Helper()
		link := f.must(t, upload, args, here...)
		meanwhile()
		content := f.file(t, "workspace", "a.txt")
		if got := request(t, "PUT", link.string("url"), body, nil); got.status != status {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
		if f.file(t, "workspace", "a.txt") != content {
			t.Errorf("%s: the file changed", name)
		}
		if got := request(t, "PUT", link.string("url"), "x", nil); got.status != 404 {
			t.Errorf("%s: the link works again: %d", name, got.status)
		}
		if state := f.receipt(t, link.string("action_id"), here...); status != 404 && state != "REFUSED" {
			t.Errorf("%s: the receipt state is %q", name, state)
		}
	}
	put("too large", target, strings.Repeat("x", 1001), 413, func() {})
	brief := object{"track": "workspace", "path": "a.txt", "expires_seconds": 1}
	put("expired", brief, "late", 404, func() { time.Sleep(1100 * time.Millisecond) })
	put("changed file", target, "after", 409, func() {
		f.must(t, "workspace_write_file", object{"path": "a.txt", "content": "between"}, here...)
	})
	delete(target, "expected_sha256")
	put("swapped for a link", target, "after", 400, func() {
		if err := os.Rename(f.path("workspace", "a.txt"), f.path("workspace", "b.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("b.txt", f.path("workspace", "a.txt")); err != nil {
			t.Fatal(err)
		}
	})
	if err := os.Rename(f.path("workspace", "b.txt"), f.path("workspace", "a.txt")); err != nil {
		t.Fatal(err)
	}
	put("lost grant", target, "after", 403, func() { f.grant(t, "writer", object{"writes": []string{"workspace/other"}}) })
	f.grant(t, "writer", object{"writes": []string{"workspace"}})
	f.change(t, "policy.json", func(doc object) { doc["deny"] = object{"writer": []string{"workspace_upload_file"}} })
	f.refused(t, "excludes workspace_upload_file", upload, target, here...)
}

func TestTransferLinksNameThePublicHost(t *testing.T) {
	f := setup(t)
	f.configure(t, func(doc object) { doc["allowed_hosts"] = []string{"collar.example"} })
	f.change(t, "policy.json", func(doc object) { doc["keys"].(object)["reader"].(object)["network"] = "public" })
	s := f.serve(t)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"file_transfer_download","arguments":{"track":"documents","path":"welcome.txt"}}}`
	got := request(t, "POST", s.url, body, map[string]string{"Host": "collar.example", "Authorization": "Bearer " + f.bearer(t, "reader")})
	_, link, _ := strings.Cut(got.body, "https://collar.example/transfers/")
	if len(link) < 43 {
		t.Fatalf("no public link: %s", got.body)
	}
	u, err := url.Parse(s.url)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/transfers/" + link[:43]
	if got := request(t, "GET", u.String(), "", map[string]string{"Host": "other.example"}); got.status != 403 {
		t.Errorf("another host name: %d", got.status)
	}
	if got := request(t, "GET", u.String(), "", map[string]string{"Host": "collar.example"}); got.status != 200 {
		t.Errorf("the public host name: %d %s", got.status, got.body)
	}
}
