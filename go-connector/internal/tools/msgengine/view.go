package msgengine

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

const (
	nextRun = "will not be read until its next run"
)

// SentRequest reads the caller's send index directly: per-recipient progress
// of a keyed send, without scanning anyone's mailbox.
func (e *Engine) SentRequest(ctx context.Context, row, key string) (map[string]any, error) {
	nonce := requestKey(row, key)
	marker, err := e.JS.Last(ctx, StreamInbox, "outcome._keys."+row+"."+nonce)
	if errors.Is(err, natsclient.ErrNotFound) {
		return map[string]any{"state": "not_found", "messages": []any{}}, nil
	}
	if err != nil {
		return nil, err
	}
	count, _ := strconv.Atoi(marker.Header["parts"])
	extra, _ := strconv.Atoi(marker.Header["extra-parts"])
	first := int64(marker.Seq) - int64(count) - int64(extra)
	messages := []map[string]any{}
	for seq := first; seq < first+int64(count); seq++ {
		st, err := e.storedAt(ctx, seq)
		if errors.Is(err, natsclient.ErrNotFound) {
			messages = append(messages, map[string]any{"state": "unavailable", "reason": "indexed message no longer retained"})
			continue
		}
		if err != nil {
			return nil, err
		}
		req, err := unpack(st.Data, st.Header)
		if err != nil {
			return nil, err
		}
		if req.str("from") != row || req.str("request_id") != nonce {
			return nil, ErrInconsistent
		}
		id, ok := req.i64("id")
		if !ok {
			id = seq
		}
		to := req.str("to")
		if to == "" {
			to = req.str("topic")
		}
		received := req.str("created_at")
		if received == "" {
			received = isoformat(st.Time)
		}
		item := map[string]any{"message_id": id, "to": to, "received_at": received, "state": "received"}
		if isRequest(req.str("kind")) && req.str("to") != "" {
			if err := e.requestProgress(ctx, item, req); err != nil {
				return nil, err
			}
		}
		messages = append(messages, item)
	}
	return map[string]any{"state": "found", "messages": messages}, nil
}

func (e *Engine) requestProgress(ctx context.Context, item map[string]any, req Msg) error {
	id := item["message_id"].(int64)
	idx, err := e.outcomeIndex(ctx, id, req, "")
	if err != nil {
		return err
	}
	outcome := currentOutcome(id, req, idx)
	if outcome != nil {
		oid, _ := outcome.i64("id")
		result, err := e.storedAt(ctx, oid)
		if err != nil {
			return err
		}
		if outcome.str("status") == "acknowledged" {
			if _, ok := item["started_at"]; !ok {
				item["started_at"], item["start_basis"] = isoformat(result.Time), "recipient acknowledged the request"
			}
			item["state"] = "started"
			delete(item, "reason")
		} else {
			if outcome.str("status") == "done" {
				item["state"] = "finished"
				delete(item, "reason")
			} else {
				item["state"], item["reason"] = "failed", "request rejected or withdrawn"
			}
			item["finished_at"] = isoformat(result.Time)
		}
	}
	now := e.now()
	state, _ := item["state"].(string)
	if (state == "received" || state == "pending" || state == "started" || state == "UNKNOWN") && req.str("deadline") != "" {
		if d, err := parseISO(req.str("deadline")); err == nil && !d.After(now) {
			item["overdue"] = true
		}
	}
	return nil
}

// received is whether the recipient accepted a request.
func (e *Engine) received(ctx context.Context, id int64, req Msg) (*bool, error) {
	yes, no := true, false
	if issue := req.str("issue"); issue != "" {
		if e.Issues == nil {
			return nil, nil
		}
		return e.Issues.Received(ctx, req.str("to"), issue), nil
	}
	for _, p := range []struct {
		author   string
		accepted []string
	}{{req.str("to"), []string{"acknowledged", "done", "rejected"}}, {req.str("from"), []string{"done", "rejected"}}} {
		res, err := e.JS.Last(ctx, StreamInbox, "outcome._result."+strconv.FormatInt(id, 10)+"."+p.author)
		if errors.Is(err, natsclient.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if contains(p.accepted, string(res.Data)) {
			return &yes, nil
		}
	}
	return &no, nil
}

// View lists unacknowledged requests, requests for inactive sessions, overdue
// deadline notices and failed wakes visible to the caller (or, for supervisors and
// message admins, to every row).
func (e *Engine) View(ctx context.Context, c Caller, scope string, messageID *int64) (map[string]any, error) {
	row := c.Row
	if !e.Dir.MessagesGranted(row) {
		return nil, e.noGrant("caller", row)
	}
	if scope != "own" && scope != "all" {
		return nil, refuse("scope must be own or all")
	}
	if scope == "all" && !e.Dir.Admin(row) {
		return nil, refuse("scope=all requires the messages administrator grant")
	}
	rows := []string{row}
	if scope == "all" {
		rows = e.Dir.Rows()
	}
	mail := map[string][]mailEntry{}
	for _, r := range rows {
		entries, err := e.mailbox(ctx, r, 0)
		if err != nil {
			return nil, err
		}
		for _, x := range entries {
			if scope == "own" {
				ok, err := e.visibleTo(ctx, x.id, x.m, row, c.Session)
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
			}
			mail[r] = append(mail[r], x)
		}
	}
	now := e.now()
	type rec struct {
		m       Msg
		created string
	}
	records := map[int64]rec{}
	var order []int64
	for _, entries := range mail {
		for _, x := range entries {
			if !isRequest(x.m.str("kind")) {
				continue
			}
			if d := x.m.str("deadline"); d != "" {
				if t, err := parseISO(d); err == nil && !t.After(now) {
					continue // deadline notices stay visible separately under overdue
				}
			}
			if _, seen := records[x.id]; !seen {
				order = append(order, x.id)
			}
			records[x.id] = rec{x.m, x.created}
		}
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	unack, notLive, unknown := []map[string]any{}, []map[string]any{}, []map[string]any{}
	for _, id := range order {
		r := records[id]
		state, err := e.received(ctx, id, r.m)
		if err != nil {
			return nil, err
		}
		item := map[string]any{"message_id": id, "from": nilIfMissing(r.m, "from"), "to": nilIfMissing(r.m, "to"), "issue": nilIfMissing(r.m, "issue"), "created_at": r.created}
		switch {
		case state == nil:
			unknown = append(unknown, withReason(item, "External delivery state unavailable"))
		case !*state:
			unack = append(unack, item)
			if r.m.str("to_session") != "" {
				target, err := e.deliveryState(ctx, id, r.m)
				if err != nil {
					return nil, err
				}
				switch ts, _ := target["target_session"].(string); ts {
				case "UNOBSERVED", "ended", "unregistered":
					merged := map[string]any{}
					for k, v := range item {
						merged[k] = v
					}
					merged["to"] = recipientOf(r.m)
					for k, v := range target {
						merged[k] = v
					}
					notLive = append(notLive, merged)
				case "UNKNOWN":
					unknown = append(unknown, withReason(item, "target session observation unavailable"))
				}
			}
		}
	}
	overdue := []map[string]any{}
	for r, entries := range mail {
		for i := len(entries) - 1; i >= 0; i-- {
			x := entries[i]
			if x.subject == "timeout."+r && x.m.str("kind") == "timeout" && x.m.str("to") == r {
				item, err := e.projectTimeout(ctx, r, x.id, x.m, x.created)
				if err != nil {
					return nil, err
				}
				if item != nil {
					overdue = append(overdue, item)
				}
			}
		}
	}
	dead, failedWake := e.deadLetters(ctx, c, scope, &unknown)
	wake := map[string]map[string]any{}
	if e.Wake != nil {
		wake = e.Wake.Classes(ctx, rows)
	}
	var lastRead map[string]string
	if e.Reads != nil {
		lastRead = e.Reads.Read(ctx, rows)
	}
	rowStatus := []map[string]any{}
	var noLive []map[string]any
	for _, r := range rows {
		var oldest any
		var ages []float64
		incomplete := false
		for _, u := range unack {
			if u["to"] != r {
				continue
			}
			if t, err := parseISO(u["created_at"].(string)); err == nil {
				ages = append(ages, max(0, now.Sub(t).Seconds()))
			} else {
				incomplete = true
			}
		}
		switch {
		case incomplete:
			oldest = "UNKNOWN"
		case len(ages) > 0:
			m := ages[0]
			for _, a := range ages {
				m = max(m, a)
			}
			oldest = m
		}
		entry := map[string]any{"row": r, "last_read_at": orUnknown(lastRead[r]),
			"last_read_basis":                   "last inbox, wait, or session digest result prepared; delivery and consumption are unconfirmed",
			"oldest_unacknowledged_age_seconds": oldest, "oldest_unread_age_seconds": "UNKNOWN",
			"unread_age_basis": "client consumption is not confirmed for all message kinds"}
		for k, v := range wake[r] {
			entry[k] = v
		}
		rowStatus = append(rowStatus, entry)
		if wake[r]["wake_status"] == nextRun {
			noLive = append(noLive, map[string]any{"row": r, "wake_status": nextRun})
		}
		if e.Wake != nil && wake[r]["wake_status"] == "UNKNOWN" {
			unknown = append(unknown, map[string]any{"row": r, "reason": "wake status unavailable"})
		}
	}
	result := map[string]any{"unacknowledged": unack, "target_not_live": notLive, "overdue": overdue, "dead_lettered": dead,
		"failed_wake": failedWake, "rows": rowStatus, "no_live_wake": orEmpty(noLive), "unknown": unknown}
	if messageID != nil {
		for k, v := range result {
			if list, ok := v.([]map[string]any); ok && k != "rows" {
				var kept []map[string]any
				for _, it := range list {
					if id, has := it["message_id"]; !has || id == *messageID {
						kept = append(kept, it)
					}
				}
				result[k] = orEmpty(kept)
			}
		}
	}
	return result, nil
}

func withReason(item map[string]any, reason string) map[string]any {
	out := map[string]any{"reason": reason}
	for k, v := range item {
		out[k] = v
	}
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "UNKNOWN"
	}
	return s
}

func orEmpty(v []map[string]any) []map[string]any {
	if v == nil {
		return []map[string]any{}
	}
	return v
}

// deadLetters reads the DLQ advisory stream: a terminated mailbox record, or
// an exhausted wake. An unread mailbox message is never dead-lettered.
func (e *Engine) deadLetters(ctx context.Context, c Caller, scope string, unknown *[]map[string]any) (dead, failed []map[string]any) {
	dead, failed = []map[string]any{}, []map[string]any{}
	err := e.JS.Scan(ctx, natsclient.ScanOptions{Stream: "DLQ", Filters: []string{">"}, Batch: 64}, func(s *natsclient.Stored) bool {
		var alert map[string]any
		if json.Unmarshal(s.Data, &alert) != nil {
			*unknown = append(*unknown, map[string]any{"dlq_sequence": s.Seq, "reason": "dead-letter record is not a JSON object"})
			return true
		}
		if alert["stream"] != "INBOX" {
			return true
		}
		seqf, _ := alert["stream_seq"].(float64)
		stored, err := e.fetchStored(ctx, int64(seqf))
		if err != nil || stored == nil {
			return true
		}
		m, err := unpack(stored.Data, stored.Header)
		if err != nil {
			return true
		}
		id, ok := m.i64("id")
		if !ok {
			id = int64(stored.Seq)
		}
		if scope != "all" {
			if vis, err := e.visibleTo(ctx, id, m, c.Row, c.Session); err != nil || !vis {
				return true
			}
		}
		consumer, _ := alert["consumer"].(string)
		item := map[string]any{"message_id": id, "from": nilIfMissing(m, "from"), "to": nilIfMissing(m, "to"), "consumer": consumer}
		switch {
		case strings.HasPrefix(consumer, "MESSAGE_"):
			if strings.Contains(s.Subject, "MSG_TERMINATED") {
				dead = append(dead, item)
			}
		case strings.HasPrefix(consumer, "wake-"), strings.HasPrefix(consumer, "MCP_EVENTS_"):
			failed = append(failed, item)
		}
		return true
	})
	if err != nil && !errors.Is(err, natsclient.ErrNotFound) {
		*unknown = append(*unknown, map[string]any{"reason": "dead-letter read unavailable"})
	}
	return dead, failed
}
