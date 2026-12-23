package msgengine

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

// InboxArgs selects one page. Offset is the continuation: zero starts at the
// tail and a positive value skips that many stream positions from the tail.
// Pages return a nonnegative next_offset of that form (or null at the end). A
// negative value selects an absolute stream sequence.
type InboxArgs struct {
	State       string
	Offset      int64
	Box         string
	Limit       int
	Session     string
	SessionOnly bool
	Cursor      *int64
	After       int64
	Deadline    time.Time
}

func pageFilters(row, box string, sessionOnly bool) [][]string {
	var groups [][]string
	if box == "inbox" {
		groups = [][]string{{"dm." + row + ".>", "outcome." + row + ".>", "timeout." + row}}
	} else {
		groups = [][]string{{"dm.*." + row, "dm.*." + row + ".>", "outcome.*." + row}, {"outcome._topic.>"}}
	}
	if sessionOnly {
		last := len(groups) - 1
		groups[last] = append(groups[last], "outcome._claim.*", "outcome._fallback.*")
	}
	return groups
}

// pageSequences lists matching stream sequences in [floor, ceiling].
func (e *Engine) pageSequences(ctx context.Context, row, box string, sessionOnly bool, floor, ceiling uint64) ([]uint64, error) {
	seen := map[uint64]bool{}
	for _, group := range pageFilters(row, box, sessionOnly) {
		err := e.JS.Scan(ctx, natsclient.ScanOptions{Stream: StreamInbox, Filters: group, StartSeq: floor, Ceiling: ceiling, HeadersOnly: true}, func(s *natsclient.Stored) bool {
			seen[s.Seq] = true
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	out := make([]uint64, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func isWanted(parts []string, row, box string) bool {
	if len(parts) < 2 {
		return false
	}
	if box == "inbox" {
		return (parts[0] == "dm" || parts[0] == "outcome" || parts[0] == "timeout") && parts[1] == row
	}
	return len(parts) >= 3 && (parts[0] == "dm" || parts[0] == "outcome") && (parts[2] == row || parts[0] == "outcome" && parts[1] == "_topic")
}

var notifyKinds = map[string]bool{"delivery_failed": true, "notice": true, "approval_granted": true, "answer": true, "stop": true,
	"outcome": true, "session_ended": true, "session_unobserved": true}

// projectRequest projects one request with its current outcome, or its
// External state when it names an issue.
func (e *Engine) projectRequest(ctx context.Context, row string, id int64, m Msg, created string, outcomes outcomeMap, haveOutcomes bool) (map[string]any, error) {
	item := project(id, m, created)
	if issue := m.str("issue"); issue != "" {
		if e.Issues != nil {
			if cur := e.Issues.State(ctx, row, issue, m.str("to")); cur != nil {
				for k, v := range cur {
					item[k] = v
				}
				return item, nil
			}
		}
		item["state"] = "UNKNOWN"
		return item, nil
	}
	if !haveOutcomes {
		var err error
		if outcomes, err = e.outcomeIndex(ctx, id, m, ""); err != nil {
			return nil, err
		}
	}
	if out := currentOutcome(id, m, outcomes); out != nil {
		item["state"], item["note"] = out.str("status"), nilIfMissing(out, "note")
		for _, f := range []string{"execution_receipt_id", "approval_card_id", "covered_by"} {
			if v, ok := out.get(f); ok {
				item[f] = v
			}
		}
		if oid, ok := out.i64("id"); ok {
			item["outcome_id"] = oid
		}
	}
	return item, nil
}

// projectTimeout reads the indexed request behind a deadline notice and
// reports it overdue unless its outcome resolved it.
func (e *Engine) projectTimeout(ctx context.Context, row string, id int64, m Msg, created string) (map[string]any, error) {
	marker, err := e.JS.Last(ctx, StreamInbox, "outcome._keys."+row+"."+m.str("request_id"))
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if m.str("request_fingerprint") != string(marker.Data) {
		return nil, nil
	}
	count, _ := strconv.Atoi(marker.Header["parts"])
	var req Msg
	for seq := int64(marker.Seq) - int64(count); seq < int64(marker.Seq); seq++ {
		original, err := e.storedAt(ctx, seq)
		if err != nil {
			return nil, err
		}
		cand, err := unpack(original.Data, original.Header)
		if err != nil {
			return nil, err
		}
		recipient := cand.str("to")
		if recipient == "" {
			recipient = cand.str("topic")
		}
		if cand.str("from") == row && recipient == m.str("recipient") && cand.str("to_session") == m.str("recipient_session") {
			req = cand
			break
		}
	}
	if req == nil {
		return nil, ErrInconsistent
	}
	reqID, _ := req.i64("id")
	idx, err := e.outcomeIndex(ctx, reqID, req, "")
	if err != nil {
		return nil, err
	}
	if out := currentOutcome(reqID, req, idx); out != nil && terminal(out.str("status")) {
		return nil, nil
	}
	body, _ := m.get("body")
	return map[string]any{"message_id": id, "subject": m.str("subject"), "sender": "system", "to": row, "body": body,
		"reply_to": reqID, "hops": int64(1), "state": "overdue", "note": nil, "created_at": created}, nil
}

// applyFallback annotates mail returned to row triage.
func (e *Engine) applyFallback(ctx context.Context, row string, id int64, item map[string]any, returned *found) error {
	r := returned.rec
	item["to"] = row
	item["original_to"] = row + "/" + r.s("original_session")
	item["fallback_reason"] = nilIfEmptyStr(r.s("reason"))
	if v := r.s("ended_at"); v != "" {
		item["fallback_at"] = v
	} else {
		item["fallback_at"] = r["unobserved_since"]
	}
	owner, err := e.record(ctx, claimSubject(id))
	if err != nil {
		return err
	}
	if owner != nil && owner.rec.s("owner_session") != "" {
		item["claimed_by"] = row + "/" + owner.rec.s("owner_session")
		status, err := e.claimObservation(ctx, row, owner)
		if err != nil {
			return err
		}
		item["claim_owner_status"] = status
		item["claimable"] = item["state"] == "pending" && (status == "UNOBSERVED" || status == "ended")
		if item["state"] == "pending" {
			item["state"] = "claimed"
		}
	}
	return nil
}

// nextOffset is the continuation that resumes at stream sequence seq: the
// nonnegative distance from the tail. It is never negative, so a caller can
// pass it back and do arithmetic on it without a surprise sign.
func nextOffset(last, seq int64) int64 {
	return max(last-seq, 0)
}

// Inbox reads one page of the caller's inbox or sent box, newest first.
func (e *Engine) Inbox(ctx context.Context, row string, a InboxArgs) (map[string]any, error) {
	st, err := e.JS.State(ctx, StreamInbox)
	if err != nil {
		return nil, err
	}
	last, first := int64(st.Last), int64(st.First)
	var sequence int64
	switch {
	case a.SessionOnly:
		sequence = last
		if a.Cursor != nil && *a.Cursor < last {
			sequence = *a.Cursor
		}
	case a.Offset < 0:
		sequence = -a.Offset
		if sequence > last {
			sequence = last
		}
	default:
		sequence = last - a.Offset
	}
	floor := max(first, 1)
	if a.SessionOnly {
		floor = max(first, a.After+1)
	}
	deadline := time.Now().Add(PageBudget)
	if !a.Deadline.IsZero() && a.Deadline.Before(deadline) {
		deadline = a.Deadline
	}
	page := []map[string]any{}
	skipped := 0
	finish := func(partial bool) map[string]any {
		out := map[string]any{"messages": page}
		if a.SessionOnly {
			var next any
			if sequence >= floor {
				next = sequence
			}
			out["next_cursor"], out["watermark"] = next, last
		} else {
			var next any
			if sequence >= floor {
				next = nextOffset(last, sequence)
			}
			out["next_offset"] = next
		}
		if partial || skipped != 0 {
			out["partial"] = true
		}
		if skipped != 0 {
			out["unreadable"] = skipped
		}
		return out
	}
	sessionRecords := map[string]*found{}
	sessionRecord := func(session string) (*found, error) {
		subj := sessionSubject(row, session)
		if f, ok := sessionRecords[subj]; ok {
			return f, nil
		}
		f, err := e.record(ctx, subj)
		if err != nil {
			return nil, err
		}
		sessionRecords[subj] = f
		return f, nil
	}
	cachedEndedFor := func(session string, seq int64) (bool, error) {
		f, err := sessionRecord(session)
		if err != nil || f == nil {
			return false, err
		}
		entry := f.rec
		if entry.s("row") != row || entry.s("session") != session {
			return false, ErrInconsistent
		}
		if entry.s("provenance") != "declared" {
			return false, nil
		}
		switch entry.s("state") {
		case "ended":
			return true, nil
		case "registered":
			if _, ok := entry.n("last_end_seq"); ok {
				until, has := entry.n("last_end_until")
				if !has {
					until = int64(f.stored.Seq)
				}
				return seq < until, nil
			}
			return false, nil
		}
		return false, ErrInconsistent
	}

	width := int64(1024)
	lower := sequence + 1
	var candidates []uint64
	for sequence >= floor && len(page) < a.Limit {
		if time.Now().After(deadline) {
			return finish(true), nil
		}
		for len(candidates) == 0 {
			sequence = lower - 1
			if sequence < floor {
				return finish(false), nil
			}
			lower = max(floor, sequence-width+1)
			scanCtx, cancel := context.WithDeadline(ctx, deadline)
			var err error
			candidates, err = e.pageSequences(scanCtx, row, a.Box, a.SessionOnly, uint64(lower), uint64(sequence))
			cancel()
			if err != nil {
				if time.Now().After(deadline) {
					return finish(true), nil
				}
				return nil, err
			}
			if len(candidates) < 32 {
				width = min(width*4, 16384)
			}
		}
		seq := candidates[len(candidates)-1]
		candidates = candidates[:len(candidates)-1]
		sequence = int64(seq) - 1
		stored, err := e.fetchStored(ctx, int64(seq))
		if errors.Is(err, natsclient.ErrUnavailable) {
			// One store read that misses its timeout is a hole in this page,
			// not a reason to refuse it: count it; the next sweep re-reads it.
			if stored, err = e.fetchStored(ctx, int64(seq)); err != nil {
				skipped++
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		if stored == nil {
			continue
		}
		parts := splitDots(stored.Subject)
		eventSeq := int64(stored.Seq)
		visEvent := ""
		if a.SessionOnly && len(parts) > 1 && parts[0] == "outcome" && (parts[1] == "_claim" || parts[1] == "_fallback") {
			var ev Rec
			if decodeJSON(stored.Data, &ev) != nil {
				return nil, ErrInconsistent
			}
			mid, ok := ev.n("message_id")
			if ev.s("row") != row || !ok {
				continue
			}
			visEvent = parts[1]
			if stored, err = e.getStored(ctx, mid); err != nil {
				return nil, err
			}
			if stored == nil {
				continue
			}
			parts = splitDots(stored.Subject)
		}
		if !isWanted(parts, row, a.Box) {
			continue
		}
		m, err := unpack(stored.Data, stored.Header)
		if err != nil {
			return nil, err
		}
		kind := m.str("kind")
		id, ok := m.i64("id")
		if !ok {
			id = int64(stored.Seq)
		}
		created := m.str("created_at")
		if created == "" {
			created = isoformat(stored.Time)
		}
		var returned *found
		if a.Box == "inbox" {
			if returned, err = e.sessionFallback(ctx, row, id, m); err != nil {
				return nil, err
			}
		}
		if a.Box == "inbox" && (m.str("to") != row || m.str("to_session") != "" && returned == nil && m.str("to_session") != a.Session) {
			continue
		}
		var owner *found
		if a.SessionOnly && isRequest(kind) {
			if owner, err = e.record(ctx, claimSubject(id)); err != nil {
				return nil, err
			}
			if owner != nil {
				if n, _ := owner.rec.n("message_id"); owner.rec.s("row") != row || n != id {
					return nil, ErrInconsistent
				}
				if owner.rec["owner_session"] == nil {
					if owner.rec.s("released_generation") == "" {
						return nil, ErrInconsistent
					}
					owner = nil
				} else if owner.rec.s("owner_session") == "" || owner.rec.s("owner_generation") == "" {
					return nil, ErrInconsistent
				}
			}
			target := m.str("to_session")
			switch {
			case target != "" && returned == nil:
				ended, err := cachedEndedFor(target, int64(stored.Seq))
				if err != nil {
					return nil, err
				}
				if visEvent != "" || target != a.Session || ended {
					continue
				}
			case returned != nil && returned.rec.s("fallback_state") == "unobserved" && target == a.Session:
				expected := int64(returned.stored.Seq)
				if owner != nil {
					expected = int64(owner.stored.Seq)
				}
				if eventSeq != expected || visEvent == "" {
					continue
				}
			default:
				var reg *found
				if a.Session != "" {
					if reg, err = sessionRecord(a.Session); err != nil {
						return nil, err
					}
				}
				if owner == nil || owner.rec.s("owner_session") != a.Session || reg == nil || reg.rec.s("state") != "registered" ||
					owner.rec.s("owner_generation") != reg.rec.s("generation") || visEvent != "_claim" || eventSeq != int64(owner.stored.Seq) {
					continue
				}
			}
		} else if a.SessionOnly {
			if visEvent != "" || m.str("to_session") == "" || returned != nil {
				continue
			}
			if m.str("to_session") != "" && returned == nil {
				ended, err := cachedEndedFor(m.str("to_session"), int64(stored.Seq))
				if err != nil {
					return nil, err
				}
				if ended {
					continue
				}
			}
		}
		if a.Box == "sent" && m.str("from") != row {
			continue
		}
		var item map[string]any
		switch {
		case isRequest(kind):
			item, err = e.projectRequest(ctx, row, id, m, created, nil, false)
			if err != nil {
				return nil, err
			}
		case kind == "timeout" && a.Box == "inbox":
			if item, err = e.projectTimeout(ctx, row, id, m, created); err != nil {
				return nil, err
			}
			if item == nil {
				continue
			}
		case notifyKinds[kind]:
			if a.State != "" && kind == "outcome" {
				continue
			}
			item = project(id, m, created)
			if kind == "outcome" {
				item["state"], item["note"] = m.str("status"), nilIfMissing(m, "note")
			} else if kind == "delivery_failed" {
				item["state"] = "undelivered"
			} else {
				item["state"] = "delivered"
			}
		default:
			continue
		}
		if returned != nil {
			if err := e.applyFallback(ctx, row, id, item, returned); err != nil {
				return nil, err
			}
		}
		state, _ := item["state"].(string)
		switch {
		case a.State == "", state == a.State, a.State == "pending" && state == "claimed",
			a.State == "open" && (state == "pending" || state == "claimed" || state == "acknowledged" || state == "UNKNOWN"):
			page = append(page, item)
		}
	}
	return finish(false), nil
}

// ReadMessage returns the one message with this id as an inbox or sent page
// would show it, or nil. A missing, expired, undecodable or foreign message
// reads the same, so the call does not say which ids exist.
func (e *Engine) ReadMessage(ctx context.Context, row string, id int64, box, session string) (map[string]any, error) {
	stored, err := e.getStored(ctx, id)
	if err != nil || stored == nil {
		return nil, err
	}
	m, err := unpack(stored.Data, stored.Header)
	if err != nil {
		return nil, nil
	}
	parts := splitDots(stored.Subject)
	if got, _ := m.i64("id"); !m.has("id") && int64(stored.Seq) != id || m.has("id") && got != id {
		return nil, nil
	}
	kind := m.str("kind")
	var returned *found
	if box == "inbox" {
		if !(len(parts) > 1 && (parts[0] == "dm" || parts[0] == "outcome" || parts[0] == "timeout") && parts[1] == row) {
			return nil, nil
		}
		if returned, err = e.sessionFallback(ctx, row, id, m); err != nil {
			if errors.Is(err, ErrInconsistent) {
				return nil, nil
			}
			return nil, err
		}
		if m.str("to") != row || m.str("to_session") != "" && returned == nil && m.str("to_session") != session {
			return nil, nil
		}
	} else if !(len(parts) >= 3 && (parts[0] == "dm" || parts[0] == "outcome") && (parts[2] == row || parts[1] == "_topic" && parts[0] == "outcome") && m.str("from") == row) {
		return nil, nil
	}
	created := m.str("created_at")
	if created == "" {
		created = isoformat(stored.Time)
	}
	var item map[string]any
	switch {
	case isRequest(kind):
		item, err = e.projectRequest(ctx, row, id, m, created, nil, false)
	case kind == "timeout" && box == "inbox":
		item, err = e.projectTimeout(ctx, row, id, m, created)
		if item == nil && err == nil {
			return nil, nil
		}
	case notifyKinds[kind]:
		item = project(id, m, created)
		switch kind {
		case "outcome":
			item["state"], item["note"] = m.str("status"), nilIfMissing(m, "note")
		case "delivery_failed":
			item["state"] = "undelivered"
		default:
			item["state"] = "delivered"
		}
	default:
		return nil, nil
	}
	if err != nil {
		if errors.Is(err, ErrInconsistent) {
			return nil, nil
		}
		return nil, err
	}
	if returned != nil {
		if err := e.applyFallback(ctx, row, id, item, returned); err != nil {
			return nil, err
		}
	}
	return item, nil
}

// RequestInventory counts and pages the row's open requests: every request
// ever addressed to it, bounded, with a true count.
func (e *Engine) RequestInventory(ctx context.Context, row, state string, offset int64, limit int, session string) (map[string]any, error) {
	st, err := e.JS.State(ctx, StreamInbox)
	if err != nil {
		return nil, err
	}
	last := int64(st.Last)
	ceiling := last - offset
	if offset < 0 {
		ceiling = -offset
	}
	counts := map[string]int{}
	type entry struct {
		seq  int64
		item map[string]any
	}
	var page []entry
	var visitErr error
	err = e.JS.Scan(ctx, natsclient.ScanOptions{Stream: StreamInbox, Filters: []string{"dm." + row + ".>"}, Batch: 64}, func(s *natsclient.Stored) bool {
		if int64(s.Seq) > last {
			return false
		}
		m, err := unpack(s.Data, s.Header)
		if err != nil || m.str("to") != row || !isRequest(m.str("kind")) {
			return true
		}
		id, ok := m.i64("id")
		if !ok {
			id = int64(s.Seq)
		}
		returned, err := e.sessionFallback(ctx, row, id, m)
		if err != nil {
			visitErr = err
			return false
		}
		if m.str("to_session") != "" && returned == nil && m.str("to_session") != session {
			return true
		}
		created := m.str("created_at")
		if created == "" {
			created = isoformat(s.Time)
		}
		item, err := e.projectRequest(ctx, row, id, m, created, nil, false)
		if err != nil {
			visitErr = err
			return false
		}
		if returned != nil {
			if err := e.applyFallback(ctx, row, id, item, returned); err != nil {
				visitErr = err
				return false
			}
		}
		cur, _ := item["state"].(string)
		counts[cur]++
		if int64(s.Seq) <= ceiling && (cur == "pending" || cur == "claimed" || state == "open" && (cur == "acknowledged" || cur == "UNKNOWN")) {
			page = append(page, entry{int64(s.Seq), item})
			if len(page) > limit+1 {
				page = page[1:]
			}
		}
		return true
	})
	if err == nil {
		err = visitErr
	}
	if err != nil {
		return nil, err
	}
	pending := counts["pending"] + counts["claimed"]
	known := pending
	if state == "open" {
		known += counts["acknowledged"]
	}
	messages := []map[string]any{}
	for i := len(page) - 1; i >= 0 && len(messages) < limit; i-- {
		messages = append(messages, page[i].item)
	}
	var next any
	if len(page) > limit {
		next = nextOffset(last, page[0].seq)
	}
	var count any = known
	if counts["UNKNOWN"] != 0 {
		count = "UNKNOWN"
	}
	return map[string]any{"messages": messages, "next_offset": next, "count": count, "known_count": known,
		"known_pending": pending, "acknowledged": counts["acknowledged"], "unknown": counts["UNKNOWN"]}, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
