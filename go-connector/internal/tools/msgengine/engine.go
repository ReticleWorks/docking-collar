// Package msgengine stores mailbox requests, replies and notices in JetStream.
package msgengine

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

// Default mailbox budgets and timeouts.
const (
	Timeout         = 2 * time.Second
	ReplyTimeout    = 10 * time.Second
	PageBudget      = 8 * time.Second
	LeaseSeconds    = 90
	IdleEndSeconds  = 6 * 60 * 60
	IdleSweep       = 60
	LeaseTTLSeconds = LeaseSeconds + IdleEndSeconds + 2*IdleSweep
	DefaultDeadline = 86400
	PageLimit       = 10
)

// Caller is the authenticated invocation. Session is the declared or signed
// routing address; Generation is concurrency metadata only, never
// authentication.
type Caller struct {
	Row        string
	Session    string
	Provenance string // "signed", "declared" or "" when sessionless
	Generation string
	// Wake marks a session-less invocation that claims exactly the message
	// that woke it (MCP Events or webhook rows).
	Wake bool
}

// Directory answers the grant questions the engine cannot know. It is read at
// call time so a policy change takes effect on the next call.
type Directory interface {
	Known(row string) bool
	MessagesGranted(row string) bool
	ReplyGranted(row string) bool

	Admin(row string) bool
	PlatformPublish(row string) bool
	Resolve(name string) string
	Rows() []string
}

// IssueState reads an external request's delivery state. Received reports
// whether the recipient accepted it; nil means UNKNOWN.
type IssueState interface {
	Received(ctx context.Context, row, issue string) *bool
	State(ctx context.Context, row, issue, recipient string) map[string]any
}

// Approvals confirms a request card created for a message.
type Approvals interface {
	Check(ctx context.Context, row string, binding map[string]any, cardID string) error
}

// WakeStatus reports a row's wake class and observed status.
type WakeStatus interface {
	Classes(ctx context.Context, rows []string) map[string]map[string]any
}

// Engine is safe for concurrent use.
type Engine struct {
	JS        *natsclient.Client
	Dir       Directory
	Issues    IssueState
	Approvals Approvals
	Wake      WakeStatus
	// Reads records the last prepared read of a row (metadata only).
	Reads Observations

	// Files stamps Links: references at send time; without it none are stamped.
	Files Files
	Now   func() time.Time
	// Receipts, when set, verifies an execution_receipt_id is one of the
	// caller's committed Connector actions.
	Receipts func(row, id string) string
}

// New returns an engine over js.
func New(js *natsclient.Client, dir Directory) *Engine {
	return &Engine{JS: js, Dir: dir, Now: time.Now}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// Rec is a decoded JSON registry record (session, claim, fallback, risk).
type Rec map[string]any

func (r Rec) s(k string) string { v, _ := r[k].(string); return v }

func (r Rec) n(k string) (int64, bool) {
	switch x := r[k].(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case int64:
		return x, true
	case float64:
		return int64(x), true
	}
	return 0, false
}

func (r Rec) b(k string) bool { v, _ := r[k].(bool); return v }

// found is a registry record with the stream record that carries it.
type found struct {
	rec    Rec
	stored *natsclient.Stored
}

func (e *Engine) record(ctx context.Context, subj string) (*found, error) {
	st, err := e.JS.Last(ctx, StreamInbox, subj)
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec Rec
	if err := decodeJSON(st.Data, &rec); err != nil || rec == nil {
		return nil, ErrInconsistent
	}
	return &found{rec, st}, nil
}

func (e *Engine) latest(ctx context.Context, subj string) (Rec, error) {
	f, err := e.record(ctx, subj)
	if f == nil || err != nil {
		return nil, err
	}
	return f.rec, nil
}

// stored reads one sequence, treating an absent record as nil.
func (e *Engine) storedAt(ctx context.Context, seq int64) (*natsclient.Stored, error) {
	if !validSeq(seq) {
		return nil, errors.New("invalid JetStream sequence")
	}
	return e.JS.Get(ctx, StreamInbox, uint64(seq))
}

func (e *Engine) fetchStored(ctx context.Context, seq int64) (*natsclient.Stored, error) {
	if !validSeq(seq) {
		return nil, nil
	}
	st, err := e.storedAt(ctx, seq)
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil, nil
	}
	return st, err
}

// getStored resolves a message id, following the legacy import marker.
func (e *Engine) getStored(ctx context.Context, id int64) (*natsclient.Stored, error) {
	if !validSeq(id) {
		return nil, nil
	}
	st, err := e.storedAt(ctx, id)
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, natsclient.ErrNotFound) {
		return nil, err
	}
	marker, err := e.JS.Last(ctx, StreamInbox, "outcome._legacy."+itoa(id))
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var body struct {
		Parts int64 `json:"parts"`
	}
	if json.Unmarshal(marker.Data, &body) != nil || !validSeq(body.Parts) {
		return nil, ErrInconsistent
	}
	st, err = e.storedAt(ctx, int64(marker.Seq)-body.Parts)
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m, err := unpack(st.Data, st.Header)
	if err != nil {
		return nil, err
	}
	if got, _ := m.i64("id"); got != id {
		return nil, ErrInconsistent
	}
	return st, nil
}

// getMsg is getStored plus decoding.
func (e *Engine) getMsg(ctx context.Context, id int64) (Msg, *natsclient.Stored, error) {
	st, err := e.getStored(ctx, id)
	if st == nil || err != nil {
		return nil, nil, err
	}
	m, err := unpack(st.Data, st.Header)
	if err != nil {
		return nil, nil, err
	}
	return m, st, nil
}

func (e *Engine) lastSeq(ctx context.Context) (uint64, error) {
	s, err := e.JS.State(ctx, StreamInbox)
	return s.Last, err
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// isoformat renders a time like Python's datetime.isoformat() in UTC.
func isoformat(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond()/1000 == 0 {
		return t.Format("2006-01-02T15:04:05") + "+00:00"
	}
	return t.Format("2006-01-02T15:04:05.000000") + "+00:00"
}

func parseISO(s string) (time.Time, error) {
	s = strings.Replace(s, "Z", "+00:00", 1)
	for _, layout := range []string{"2006-01-02T15:04:05.999999999-07:00", "2006-01-02T15:04:05-07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("invalid timestamp")
}
