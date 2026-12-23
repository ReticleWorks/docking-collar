package natsclient_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient/natstest"
)

// The transport contract the message engine builds on, against a real server:
// a lost Nats-Expected-Last-Sequence race is a definite refusal, an atomic
// batch commits all parts or none, and a scan stops at its ceiling.
func TestFenceBatchAndScan(t *testing.T) {
	c, _ := natstest.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	st, err := c.State(ctx, "INBOX")
	if err != nil || st.Last != 0 {
		t.Fatalf("empty stream state: %+v %v", st, err)
	}
	if _, err := c.Publish(ctx, "dm.a.b", []byte("one"), map[string]string{"Nats-Expected-Last-Sequence": "0"}); err != nil {
		t.Fatal(err)
	}
	_, err = c.Publish(ctx, "dm.a.b", []byte("two"), map[string]string{"Nats-Expected-Last-Sequence": "0"})
	if !natsclient.IsWrongLastSequence(err) {
		t.Fatalf("stale fence must be a definite refusal, got %v", err)
	}
	last, err := c.Commit(ctx, 1, []natsclient.Record{
		{Subject: "dm.a.c", Data: []byte("x"), Header: map[string]string{"k": "v"}},
		{Subject: "dm.a.d", Data: []byte("y")},
	}, nil)
	if err != nil || last != 3 {
		t.Fatalf("batch commit: %d %v", last, err)
	}
	if _, err := c.Commit(ctx, 1, []natsclient.Record{{Subject: "dm.a.e"}, {Subject: "dm.a.f"}}, nil); !natsclient.IsWrongLastSequence(err) {
		t.Fatalf("batch on a stale revision must be refused whole, got %v", err)
	}
	st, _ = c.State(ctx, "INBOX")
	if st.Last != 3 {
		t.Fatalf("refused batch must store nothing, last=%d", st.Last)
	}
	got, err := c.Get(ctx, "INBOX", 2)
	if err != nil || got.Header["k"] != "v" || string(got.Data) != "x" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := c.Get(ctx, "INBOX", 99); !errors.Is(err, natsclient.ErrNotFound) {
		t.Fatalf("absent sequence: %v", err)
	}
	var seen []uint64
	err = c.Scan(ctx, natsclient.ScanOptions{Stream: "INBOX", Filters: []string{"dm.a.>"}, Ceiling: 2}, func(s *natsclient.Stored) bool {
		seen = append(seen, s.Seq)
		return true
	})
	if err != nil || len(seen) != 2 || seen[1] != 2 {
		t.Fatalf("scan to ceiling: %v %v", seen, err)
	}
	next, err := c.Next(ctx, "INBOX", 2, "dm.a.d")
	if err != nil || next.Seq != 3 {
		t.Fatalf("next by subject: %+v %v", next, err)
	}
}
