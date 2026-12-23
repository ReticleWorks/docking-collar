package msgengine

import (
	"context"
	"errors"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/tools/waitq"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

// Time budgets for polling, wake subscriptions and response preparation.
const (
	WaitCap         = 45 * time.Second
	RequestCeiling  = 55 * time.Second
	PollInterval    = 2 * time.Second
	WakeSafety      = 15 * time.Second
	InventoryBudget = 20 * time.Second
	PostReadBudget  = 8 * time.Second
)

// PollArgs select a long-poll read.
type PollArgs struct {
	State          string
	Offset         int64
	Box            string
	Wait           time.Duration
	Limit          int
	IncludeNotices bool
	NoticeAck      []string
}

// Poll reads one page and re-reads when a record for the row is stored (or on
// the safety interval) until it has messages or the wait passes. It shares
// the waitq loop with every other long-poll in the Connector.
func (e *Engine) Poll(ctx context.Context, c Caller, a PollArgs) (map[string]any, error) {
	row := c.Row
	if a.State != "" && a.State != "pending" && a.State != "open" && a.State != "acknowledged" && a.State != "done" && a.State != "rejected" ||
		a.Box != "inbox" && a.Box != "sent" {
		return nil, refuse("use box inbox/sent and status pending/open/acknowledged/done/rejected or empty")
	}
	if a.Wait < 0 {
		return nil, refuse("wait seconds must be at least 0")
	}
	if a.Limit < 1 {
		return nil, refuse("limit must be a whole number of at least 1")
	}
	started := time.Now()
	wait := min(a.Wait, WaitCap)
	ceiling := started.Add(RequestCeiling)
	readDeadline := ceiling.Add(-PostReadBudget)
	var waker *natsclient.Waker
	if wait > 0 && e.Dir.MessagesGranted(row) {
		waker = e.JS.Wake(ctx, e.wakeGroups(ctx, row, a.IncludeNotices))
		defer waker.Close()
	}
	var wake <-chan struct{}
	interval := PollInterval
	if waker != nil {
		wake, interval = waker.C, WakeSafety
	}
	acks := a.NoticeAck
	var result map[string]any
	arrived := false
	err := waitq.Until(ctx, wait, interval, wake, func(ctx context.Context) (bool, error) {
		if !e.Dir.MessagesGranted(row) {
			return false, e.noGrant("caller", row)
		}
		var page map[string]any
		var err error
		stage := "inbox"
		if a.Box == "inbox" && a.State == "open" {
			budget := min(InventoryBudget, max(50*time.Millisecond, time.Until(readDeadline)))
			ictx, cancel := context.WithTimeout(ctx, budget)
			page, err = e.RequestInventory(ictx, row, a.State, a.Offset, a.Limit, c.Session)
			cancel()
			if err != nil && errors.Is(err, context.DeadlineExceeded) && time.Until(readDeadline) > 0 {
				// A full count must not prevent access to a readable page of work.
				if page, err = e.Inbox(ctx, row, InboxArgs{State: a.State, Offset: a.Offset, Box: a.Box, Limit: a.Limit, Session: c.Session, Deadline: readDeadline}); err == nil {
					states := map[string]int{}
					msgs, _ := page["messages"].([]map[string]any)
					for _, m := range msgs {
						s, _ := m["state"].(string)
						states[s]++
					}
					page["count"], page["known_count"] = "UNKNOWN", len(msgs)-states["UNKNOWN"]
					page["known_pending"], page["acknowledged"], page["unknown"] = states["pending"]+states["claimed"], states["acknowledged"], states["UNKNOWN"]
				}
			}
		} else {
			page, err = e.Inbox(ctx, row, InboxArgs{State: a.State, Offset: a.Offset, Box: a.Box, Limit: a.Limit, Session: c.Session, Deadline: readDeadline})
		}
		if err == nil && a.IncludeNotices {
			stage = "notices"
			nctx, cancel := context.WithTimeout(ctx, max(time.Millisecond, time.Until(ceiling)))
			notices, nerr := e.Notices(nctx, row, a.Limit, acks)
			cancel()
			acks = nil
			var re *RequestError
			switch {
			case nerr == nil:
				if len(notices) != 0 {
					page["notices"] = notices
				}
			case errors.As(nerr, &re):
				return false, nerr
			default:
				page["notices_status"] = "UNKNOWN"
			}
		}
		if err != nil {
			var re *RequestError
			if errors.As(err, &re) {
				return false, err
			}
			return false, &StageError{Stage: stage, Err: err}
		}
		if !e.Dir.MessagesGranted(row) {
			return false, e.noGrant("caller", row)
		}
		result = page
		msgs, _ := page["messages"].([]map[string]any)
		notices, _ := page["notices"].([]map[string]any)
		arrived = len(msgs) != 0 || len(notices) != 0 || page["next_offset"] != nil
		return arrived, nil
	})
	if err != nil && !errors.Is(err, waitq.ErrTimeout) {
		return nil, err
	}
	if (a.Box == "inbox" || a.IncludeNotices) && e.Reads != nil && time.Now().Before(ceiling) {
		_ = e.Reads.Record(ctx, row)
	}
	_ = arrived
	return result, nil
}

// StageError names the failing phase of a read without exposing message
// content or exception text.
type StageError struct {
	Stage string
	Err   error
}

func (e *StageError) Error() string {
	return "JetStream inbox read failed; retry the read (" + e.Stage + ": " + errKind(e.Err) + ")"
}
func (e *StageError) Unwrap() error { return e.Err }

func errKind(err error) string {
	switch {
	case errors.Is(err, natsclient.ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
		return "TimeoutError"
	case errors.Is(err, ErrInconsistent):
		return "RuntimeError"
	}
	return "Error"
}
