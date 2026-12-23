package msgengine

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

// okey keys an outcome by its author; none is the stop/topic aggregate.
type okey struct {
	author string
	none   bool
}

// Outcome is a stored reply (kind outcome) with its stream sequence as id.
type outcomeMap = map[okey]Msg

var digits = regexp.MustCompile(`^[0-9]+$`)

// outcomeIndex reads the per-author result markers for a request. Each marker
// names the outcome record; a marker that disagrees with its record is an
// inconsistency, never silently skipped.
func (e *Engine) outcomeIndex(ctx context.Context, id int64, req Msg, actor string) (outcomeMap, error) {
	if !validSeq(id) {
		return nil, errors.New("invalid request sequence")
	}
	type ix struct {
		suffix string
		key    okey
	}
	var indexes []ix
	if req.has("topic") {
		indexes = append(indexes, ix{"_topic", okey{none: true}})
		if actor != "" {
			indexes = append(indexes, ix{"_topic." + actor, okey{author: actor}})
		}
	} else {
		seen := map[string]bool{}
		for _, name := range []string{req.str("from"), req.str("to")} {
			if !seen[name] {
				seen[name] = true
				indexes = append(indexes, ix{name, okey{author: name}})
			}
		}
		indexes = append(indexes, ix{"_stop", okey{none: true}})
	}
	out := outcomeMap{}
	for _, x := range indexes {
		marker, err := e.JS.Last(ctx, StreamInbox, "outcome._result."+strconv.FormatInt(id, 10)+"."+x.suffix)
		if errors.Is(err, natsclient.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		seq := int64(marker.Seq) - 1
		if h, ok := marker.Header["outcome-seq"]; ok {
			if !digits.MatchString(h) {
				return nil, ErrInconsistent
			}
			seq, _ = strconv.ParseInt(h, 10, 64)
		}
		if !validSeq(seq) || seq >= int64(marker.Seq) {
			return nil, ErrInconsistent
		}
		saved, err := e.storedAt(ctx, seq)
		if errors.Is(err, natsclient.ErrNotFound) {
			return nil, ErrInconsistent
		}
		if err != nil {
			return nil, err
		}
		outcome, err := unpack(saved.Data, saved.Header)
		if err != nil {
			return nil, ErrInconsistent
		}
		if r, _ := outcome.i64("reply_to"); outcome.str("kind") != "outcome" || r != id ||
			(!x.key.none && outcome.str("from") != x.key.author) || outcome.str("from") == "" ||
			outcome.str("status") != string(marker.Data) {
			return nil, ErrInconsistent
		}
		if !outcome.has("id") {
			outcome = append(outcome, kv{"id", seq})
		}
		out[x.key] = outcome
	}
	return out, nil
}

// currentOutcome is the outcome that governs a request: a stop wins, then a
// sender withdrawal (unless the recipient already finished), then the
// recipient's.
func currentOutcome(id int64, req Msg, outcomes outcomeMap) Msg {
	if stopped := outcomes[okey{none: true}]; stopped != nil {
		return stopped
	}
	if req.has("topic") {
		return nil
	}
	recipient := outcomes[okey{author: req.str("to")}]
	withdrawn := outcomes[okey{author: req.str("from")}]
	if withdrawn != nil && terminal(withdrawn.str("status")) && !(recipient != nil && terminal(recipient.str("status"))) {
		return withdrawn
	}
	return recipient
}

func terminal(status string) bool { return status == "done" || status == "rejected" }

// riskLevel mirrors risk.OPERATIONS. An unknown operation fails closed.
func riskLevel(operation string) string {
	switch operation {
	case "":
		return "low"
	case "low_risk", "production_apply":
		return "low"
	}
	return "high"
}

// validOperation is the declared-operation vocabulary.
func validOperation(op string) bool {
	switch op {
	case "low_risk", "production_apply", "outward_facing", "live_restart", "live_stop", "irreversible", "credential", "destructive", "spend_over_cap":
		return true
	}
	return false
}

func recipientOf(m Msg) string {
	to := m.str("to")
	if to != "" && m.str("to_session") != "" {
		return to + "/" + m.str("to_session")
	}
	return to
}

// project renders a stored message as an inbox item.
func project(id int64, m Msg, created string) map[string]any {
	hops := int64(1)
	if h, ok := m.i64("hops"); ok {
		hops = h
	}
	thread := id
	if t, ok := m.i64("thread"); ok && t != 0 {
		thread = t
	}
	kind := m.str("kind")
	if kind == "" {
		kind = "request"
	}
	body, _ := m.get("body")
	out := map[string]any{"message_id": id, "subject": m.str("subject"), "sender": m.str("from"), "to": recipientOf(m),
		"body": body, "reply_to": nilIfMissing(m, "reply_to"), "hops": hops, "state": "pending", "note": nil,
		"created_at": created, "kind": kind, "thread": thread, "deadline": nilIfMissing(m, "deadline"),
		"issue": nilIfMissing(m, "issue"), "project": nilIfMissing(m, "project"), "topic": nilIfMissing(m, "topic"),
		"expires_at": nil}
	if secs, ok := m.i64("expires_seconds"); ok && secs != 0 && created != "" {
		if t, err := parseISO(created); err == nil {
			out["expires_at"] = isoformat(t.Add(time.Duration(secs) * time.Second))
		}
	}
	if refs, _ := m.get("refs"); refs != nil && !emptyRefs(refs) {
		out["refs"] = refs
	}
	if op := m.str("operation"); op != "" {
		out["operation"], out["risk_class"], out["requested_action"] = op, riskLevel(op), nilIfMissing(m, "requested_action")
	}
	if c := m.str("approval_card_id"); c != "" {
		out["approval_card_id"] = c
	}
	if kind == "outcome" {
		out["outcome_id"] = id
	}
	if v := m.str("execution_receipt_id"); v != "" {
		out["execution_receipt_id"] = v
	}
	if v, ok := m.i64("covered_by"); ok && v != 0 {
		out["covered_by"] = v
	}
	if fs := m.str("from_session"); fs != "" {
		prov := m.str("session_provenance")
		if prov == "" {
			prov = "signed"
		}
		out["sender_session"], out["sender_session_provenance"], out["session_provenance"] = fs, prov, prov
	}
	return out
}

func nilIfMissing(m Msg, k string) any {
	if v, ok := m.get(k); ok {
		return v
	}
	return nil
}
