package collar_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/ReticleWorks/docking-collar/internal/mailbox"
	"github.com/ReticleWorks/docking-collar/internal/mailbox/natstest"
)

// messaging gives both agents a mailbox on a real server.
func messaging(t *testing.T) (f fixture, restart func()) {
	t.Helper()
	port, store := natstest.FreePort(t), t.TempDir()
	stop := natstest.StartServer(t, port, store)
	f = setup(t)
	f.grant(t, "writer", object{"messages": true})
	f.grant(t, "reader", object{"messages": true})
	f.configure(t, func(doc object) {
		doc["messaging"] = object{"nats_url": fmt.Sprintf("nats://127.0.0.1:%d", port), "provision": true}
	})
	return f, func() { stop(); natstest.StartServer(t, port, store) }
}

func (r result) messages() []any { list, _ := r.field("messages").([]any); return list }

func TestRequestLifecycle(t *testing.T) {
	f, _ := messaging(t)
	s := f.serve(t)
	writer := []string{"--http", s.url}
	reader := []string{"--http", s.url, "--token-file", f.reader}
	request := object{"to": "reader", "subject": "Remove the old build", "body": "It is no longer used.",
		"operation": "destructive", "requested_action": "delete build 41", "request_key": "build-41"}
	sent := f.must(t, "agent_message_send", request, writer...)
	id := sent.field("message_id")
	if sent.string("risk_class") != "high" || id == nil {
		t.Fatalf("send: %v", sent.Structured)
	}
	cursor := f.must(t, "agent_message_wait", object{"timeout_seconds": 0}, writer...).field("cursor")
	pending := f.must(t, "agent_message_wait", object{"timeout_seconds": 5}, reader...).messages()
	if len(pending) != 1 || pending[0].(object)["message_id"] != id {
		t.Fatalf("the recipient waits for: %v", pending)
	}
	f.refused(t, "only the recipient can acknowledge", "agent_message_reply", object{"message_id": id, "status": "acknowledged", "note": "x"}, writer...)
	for _, status := range []string{"acknowledged", "done"} {
		got := f.must(t, "agent_message_reply", object{"message_id": id, "status": status, "note": "Build 41: " + status}, reader...)
		if got.string("state") != status {
			t.Fatalf("reply %s: %v", status, got.Structured)
		}
	}
	f.refused(t, "already done", "agent_message_reply", object{"message_id": id, "status": "rejected", "note": "x"}, reader...)
	outcomes := f.must(t, "agent_message_wait", object{"timeout_seconds": 5, "after": cursor}, writer...).messages()
	if len(outcomes) != 2 || outcomes[1].(object)["state"] != "done" {
		t.Fatalf("the sender waits for: %v", outcomes)
	}
	progress := f.must(t, "agent_message_view", object{"request_key": "build-41"}, writer...).messages()
	if len(progress) != 1 || progress[0].(object)["note"] != "Build 41: done" {
		t.Fatalf("progress: %v", progress)
	}
	thread := f.must(t, "agent_message_replay", object{"thread": id}, reader...).messages()
	if len(thread) != 3 {
		t.Fatalf("thread: %v", thread)
	}
	for _, test := range []struct {
		reason string
		change object
	}{
		{"nobody", object{"to": "nobody", "request_key": "other"}},
		{"request_key was already used", object{"subject": "Another subject"}},
		{"subject", object{"subject": "", "request_key": "other"}},
	} {
		args := object{}
		for _, fields := range []object{request, test.change} {
			for name, value := range fields {
				args[name] = value
			}
		}
		f.refused(t, test.reason, "agent_message_send", args, writer...)
	}
	f.refused(t, "unknown field", "agent_message_reply", object{"message_id": id, "status": "done", "note": "x", "approval_card_id": "1"}, reader...)
	f.grant(t, "reader", object{"messages": false})
	f.refused(t, "messages: true", "agent_message_inbox", object{}, reader...)
}

// A wait returns what is new in order, however much there is and however many
// requests are still open.
func TestWaitMissesNothing(t *testing.T) {
	f, _ := messaging(t)
	s := f.serve(t)
	writer := []string{"--http", s.url}
	reader := []string{"--http", s.url, "--token-file", f.reader}
	for i := range 3 {
		f.must(t, "agent_message_send", object{"to": "reader", "subject": fmt.Sprint("Request ", i), "body": "x"}, writer...)
	}
	cursor := f.must(t, "agent_message_wait", object{"timeout_seconds": 0}, reader...).field("cursor")
	for i := range 5 {
		f.must(t, "agent_message_send", object{"to": "reader", "kind": "answer", "subject": fmt.Sprint("Answer ", i), "body": "x"}, writer...)
	}
	var answers []string
	for range 4 {
		got := f.must(t, "agent_message_wait", object{"timeout_seconds": 0, "limit": 2, "after": cursor}, reader...)
		cursor = got.field("cursor")
		for _, message := range got.messages() {
			if item := message.(object); item["kind"] == "answer" {
				answers = append(answers, item["subject"].(string))
			}
		}
	}
	if fmt.Sprint(answers) != "[Answer 0 Answer 1 Answer 2 Answer 3 Answer 4]" {
		t.Fatalf("the waits returned %v", answers)
	}
}

// The stream belongs to the operator once it exists, and a check never makes it.
func TestProvisionOnlyCreates(t *testing.T) {
	f, _ := messaging(t)
	var address string
	f.configure(t, func(doc object) { address = doc["messaging"].(object)["nats_url"].(string) })
	nc, err := nats.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	requireRun(t, "doctor", "--config", f.config)
	requireRun(t, "list", "--config", f.config)
	if _, err := js.Stream(t.Context(), mailbox.Stream); !errors.Is(err, jetstream.ErrStreamNotFound) {
		t.Fatalf("a check created the stream: %v", err)
	}
	if _, err := js.CreateStream(t.Context(), jetstream.StreamConfig{Name: mailbox.Stream, Subjects: []string{"collar.>"},
		MaxAge: 24 * time.Hour, AllowAtomicPublish: true, AllowMsgTTL: true}); err != nil {
		t.Fatal(err)
	}
	f.must(t, "agent_message_send", object{"to": "reader", "subject": "x", "body": "x"})
	stream, err := js.Stream(t.Context(), mailbox.Stream)
	if err != nil {
		t.Fatal(err)
	}
	if age := stream.CachedInfo().Config.MaxAge; age != 24*time.Hour {
		t.Fatalf("the maximum age is now %s", age)
	}
}

func TestMailboxSurvivesRestart(t *testing.T) {
	f, restart := messaging(t)
	args := object{"to": []string{"reader", "writer"}, "subject": "Note", "body": "Text", "request_key": "restart"}
	if first := f.must(t, "agent_message_send", args); first.field("duplicate") != false {
		t.Fatalf("send: %v", first.Structured)
	}
	restart()
	if again := f.must(t, "agent_message_send", args); again.field("duplicate") != true {
		t.Fatalf("a repeat after a restart: %v", again.Structured)
	}
	if inbox := f.must(t, "agent_message_inbox", object{"status": "pending"}, "--token-file", f.reader).messages(); len(inbox) != 1 {
		t.Fatalf("the recipient has %d messages: %v", len(inbox), inbox)
	}
}

func TestTopicNotices(t *testing.T) {
	f, _ := messaging(t)
	s := f.serve(t)
	reader := []string{"--http", s.url, "--token-file", f.reader}
	f.must(t, "agent_message_subscribe", object{"topic": "topic.builds.*"}, reader...)
	for i := range 12 {
		f.must(t, "agent_message_send", object{"kind": "notice", "topic": "topic.builds.main", "subject": fmt.Sprint("Update ", i), "body": "x"}, "--http", s.url)
	}
	f.must(t, "agent_message_pause", object{"until": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, reader...)
	read := func(ack []string) []any {
		got := f.must(t, "agent_message_inbox", object{"limit": 10, "notice_ack": ack}, reader...)
		notices, _ := got.field("notices").([]any)
		return notices
	}
	if held := read([]string{}); len(held) != 0 {
		t.Fatalf("a paused agent received %v", held)
	}
	f.must(t, "agent_message_resume", object{}, reader...)
	var subjects, ack []string
	for {
		page := read(ack)
		if len(page) == 0 {
			break
		}
		ack = nil
		for _, notice := range page {
			subjects = append(subjects, notice.(object)["subject"].(string))
			ack = append(ack, notice.(object)["ack_id"].(string))
		}
		if len(subjects) > 12 {
			t.Fatalf("notices arrived again: %v", subjects)
		}
	}
	if len(subjects) != 12 || subjects[0] != "Update 0" || subjects[11] != "Update 11" {
		t.Fatalf("notices: %v", subjects)
	}
	f.must(t, "agent_message_unsubscribe", object{"topic": "topic.builds.*"}, reader...)
}

// A wait must outlast the 40 seconds at which stdio calls once failed.
func TestLongWaits(t *testing.T) {
	f, _ := messaging(t)
	s := f.serve(t)
	for name, test := range map[string]struct {
		args    object
		options []string
		minimum time.Duration
	}{
		"stdio":    {object{"timeout_seconds": 41}, nil, 41 * time.Second},
		"terminal": {object{"until": "terminal"}, nil, 45 * time.Second},
		"http":     {object{"timeout_seconds": 41}, []string{"--http", s.url}, 41 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			got := f.must(t, "agent_message_wait", test.args, test.options...)
			if waited := time.Since(start); waited < test.minimum || len(got.messages()) != 0 {
				t.Errorf("the wait returned after %s with %v", waited, got.Structured)
			}
		})
	}
}

func TestToolsWorkWithoutTheMessageServer(t *testing.T) {
	f := setup(t)
	f.grant(t, "writer", object{"messages": true})
	f.configure(t, func(doc object) {
		doc["messaging"] = object{"nats_url": fmt.Sprintf("nats://127.0.0.1:%d", natstest.FreePort(t))}
	})
	f.must(t, "documents_read", object{"path": "welcome.txt"})
	got := f.call(t, "agent_message_send", object{"to": "writer", "subject": "x", "body": "x"})
	if got.string("error.code") != "CALL_RETRY" || !strings.Contains(got.text(), "Nothing was stored") {
		t.Fatalf("send without a server: %s", got.text())
	}
}
