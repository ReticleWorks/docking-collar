package msgengine_test

import (
	"testing"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/tools/msgengine"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient/natstest"
)

type standaloneRows struct{}

func (standaloneRows) Known(row string) bool             { return row == "writer" || row == "reader" }
func (d standaloneRows) MessagesGranted(row string) bool { return d.Known(row) }
func (d standaloneRows) ReplyGranted(row string) bool    { return d.Known(row) }
func (standaloneRows) Admin(string) bool                 { return false }
func (standaloneRows) PlatformPublish(string) bool       { return false }
func (standaloneRows) Rows() []string                    { return []string{"writer", "reader"} }
func (d standaloneRows) Resolve(name string) string {
	if d.Known(name) {
		return name
	}
	return ""
}

func TestStandaloneMailboxDeliversAndReadsByRequestKey(t *testing.T) {
	js, _ := natstest.Start(t)
	mailbox := msgengine.New(js, standaloneRows{})
	sender := msgengine.Caller{Row: "writer"}
	args := msgengine.SendArgs{To: []string{"reader"}, Kind: "request",
		Subject: "Fixture message", Body: "Ask: review a document\nDone when: review is recorded", RequestKey: "fixture-001"}
	first, err := mailbox.Send(t.Context(), sender, args)
	if err != nil || first["duplicate"] != false {
		t.Fatalf("the mailbox did not accept the request: %v", err)
	}
	retried, err := mailbox.Send(t.Context(), sender, args)
	if err != nil || retried["duplicate"] != true {
		t.Fatalf("the mailbox did not resolve the repeated request key: %v", err)
	}
	page, err := mailbox.Inbox(t.Context(), "reader", msgengine.InboxArgs{Box: "inbox", Limit: 10, State: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	messages, ok := page["messages"].([]map[string]any)
	if !ok || len(messages) != 1 || messages[0]["subject"] != args.Subject {
		t.Fatal("the recipient did not get exactly one message")
	}
	if _, err := mailbox.View(t.Context(), msgengine.Caller{Row: "reader"}, "all", nil); err == nil {
		t.Fatal("a regular recipient read the administrator's mailbox view")
	}
}
