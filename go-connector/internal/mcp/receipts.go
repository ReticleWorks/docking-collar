package mcp

import (
	"sync"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

const receiptCapacity = 2048

type failureReceipt struct {
	ID        string             `json:"id"`
	Tool      string             `json:"tool"`
	Result    string             `json:"result"`
	Code      string             `json:"code"`
	Certainty envelope.Certainty `json:"certainty"`
	Time      time.Time          `json:"time"`
}

type recentFailure struct {
	owner   string
	receipt failureReceipt
}

// receipts retains recent failures without call arguments or payloads.
type receipts struct {
	lock  sync.Mutex
	byID  map[string]recentFailure
	order []string
	next  int
}

func (r *receipts) put(owner, tool string, failure envelope.Error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.byID == nil {
		r.byID = make(map[string]recentFailure)
	}
	if len(r.order) < receiptCapacity {
		r.order = append(r.order, failure.ActionID)
	} else {
		delete(r.byID, r.order[r.next])
		r.order[r.next] = failure.ActionID
		r.next = (r.next + 1) % receiptCapacity
	}
	result := "unknown"
	if failure.Certainty == envelope.NotDispatched {
		result = "refused"
	}
	r.byID[failure.ActionID] = recentFailure{owner, failureReceipt{
		ID: failure.ActionID, Tool: tool, Result: result,
		Code: failure.Code, Certainty: failure.Certainty, Time: time.Now().UTC(),
	}}
}

type receiptPage struct {
	Receipts   []failureReceipt `json:"receipts"`
	Unresolved []struct{}       `json:"unresolved"`
	NextCursor *string          `json:"next_cursor"`
}

func (r *receipts) find(owner, id string) receiptPage {
	r.lock.Lock()
	defer r.lock.Unlock()
	page := receiptPage{Receipts: []failureReceipt{}, Unresolved: []struct{}{}}
	if stored, ok := r.byID[id]; ok && stored.owner == owner &&
		time.Since(stored.receipt.Time) <= 15*time.Minute {
		page.Receipts = append(page.Receipts, stored.receipt)
	}
	return page
}
