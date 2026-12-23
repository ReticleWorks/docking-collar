package msgengine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

// sessionFallback is the row-triage record of mail whose target session
// ended or lapsed, or nil.
func (e *Engine) sessionFallback(ctx context.Context, row string, id int64, m Msg) (*found, error) {
	if m.str("to") != row || m.str("to_session") == "" {
		return nil, nil
	}
	rec, err := e.record(ctx, fallbackSubject(id))
	if err != nil || rec == nil {
		return nil, err
	}
	if n, _ := rec.rec.n("message_id"); n != id || rec.rec.s("row") != row || rec.rec.s("original_session") != m.str("to_session") {
		return nil, ErrInconsistent
	}
	return rec, nil
}

func (e *Engine) recipientVisible(ctx context.Context, id int64, m Msg, row, session string) (bool, error) {
	if m.str("to") != row {
		return false, nil
	}
	ret, err := e.sessionFallback(ctx, row, id, m)
	if err != nil {
		return false, err
	}
	return m.str("to_session") == "" || ret != nil || m.str("to_session") == session, nil
}

func (e *Engine) visibleTo(ctx context.Context, id int64, m Msg, row, session string) (bool, error) {
	if m.str("from") == row {
		return true, nil
	}
	return e.recipientVisible(ctx, id, m, row, session)
}

// recipientRequest applies an ended-session return and checks an explicit
// row-mail claim before the recipient replies or sends in reply.
func (e *Engine) recipientRequest(ctx context.Context, row, session, provenance string, id int64, req Msg, storedSeq int64, generation string) (Msg, *found, error) {
	if provenance == "declared" && session != "" {
		reg, err := e.latest(ctx, sessionSubject(row, session))
		if err != nil {
			return nil, nil, err
		}
		if reg != nil {
			if err := checkGeneration(reg, generation); err != nil {
				return nil, nil, err
			}
		} else if generation != "" {
			return nil, nil, refuse("register the current session first")
		}
	}
	target := req.str("to_session")
	returned, err := e.sessionFallback(ctx, row, id, req)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case returned != nil:
		req = req.without("to_session")
	case target != "":
		if target != session {
			return nil, nil, refuse("request is addressed to a different session")
		}
		if provenance == "declared" {
			ended, err := e.endedFor(ctx, row, target, storedSeq)
			if err != nil {
				return nil, nil, err
			}
			if ended != nil {
				return nil, nil, refuse("request's session ended; it is returning to row triage")
			}
		}
	}
	if req.str("to_session") == "" {
		owner, err := e.latest(ctx, claimSubject(id))
		if err != nil {
			return nil, nil, err
		}
		if !(provenance == "declared" || returned != nil || (owner != nil && owner.s("owner_provenance") == "signed")) {
			return req, returned, nil
		}
		var reg Rec
		if session != "" {
			if reg, err = e.latest(ctx, sessionSubject(row, session)); err != nil {
				return nil, nil, err
			}
		}
		if owner == nil || owner.s("row") != row || owner.s("owner_session") != session || reg == nil ||
			reg.s("state") != "registered" || owner.s("owner_generation") != reg.s("generation") {
			if holder := owner.s("owner_session"); owner != nil && owner.s("row") == row && holder != "" && holder != session {
				return nil, nil, refuse("session %s of row %s holds the claim. Reply from the recorded owner. Claim the request only if the inbox marks it claimable. An acknowledged request stays with its recorded owner until that session ends; then claim it with transfer_authority.", holder, row)
			}
			return nil, nil, refuse("claim this row request before replying")
		}
	}
	return req, returned, nil
}

// senderWithdraws: the sending session may always withdraw its own request;
// another session of the row may withdraw it only while nobody has it.
func (e *Engine) senderWithdraws(ctx context.Context, row, session string, id int64, req Msg) (bool, error) {
	sentFrom := req.str("from_session")
	if session == sentFrom {
		return session != "" && session != req.str("to_session"), nil
	}
	if session == "" {
		return false, nil
	}
	if sentFrom != "" {
		status, err := e.sessionStatus(ctx, row, sentFrom)
		if err != nil {
			return false, err
		}
		if status == "live" || status == "UNKNOWN" {
			return false, nil
		}
	}
	idx, err := e.outcomeIndex(ctx, id, req, row)
	if err != nil {
		return false, err
	}
	if out := currentOutcome(id, req, idx); out != nil && out.str("status") == "acknowledged" {
		return false, nil
	}
	return e.undelivered(ctx, id, req)
}

func riskSubject(id any, row string) string {
	return fmt.Sprintf("outcome._message_risk.%v.%s", id, row)
}

// savedRisk reads the recipient's high-risk classification of a message.
func (e *Engine) savedRisk(ctx context.Context, id int64, row string) (Rec, error) {
	var st *natsclientStored
	for _, suffix := range []string{".*.*", ".*", ""} {
		s, err := e.JS.Last(ctx, StreamInbox, riskSubject(id, row)+suffix)
		if err == nil {
			st = s
			break
		}
		if !errors.Is(err, natsclient.ErrNotFound) {
			return nil, err
		}
	}
	if st == nil {
		return nil, nil
	}
	var rec Rec
	if decodeJSON(st.Data, &rec) != nil {
		return nil, refuse("Message approval record is inconsistent; read the request before proceeding.")
	}
	if n, _ := rec.n("message_id"); n != id || rec.s("recipient") != row || rec.s("risk_class") != "high" {
		return nil, refuse("Message approval record is inconsistent; read the request before proceeding.")
	}
	return rec, nil
}

type natsclientStored = natsclient.Stored

func approvalBinding(b Rec) Rec {
	if inner, ok := b["approval_binding"].(map[string]any); ok {
		return Rec(inner)
	}
	return b
}

func (e *Engine) approvalOwner(ctx context.Context, binding Rec) (int64, error) {
	orig := approvalBinding(binding)
	id, _ := orig.n("message_id")
	st, err := e.JS.Last(ctx, StreamInbox, riskSubject("*", orig.s("recipient"))+"."+strconv.FormatInt(id, 10))
	if errors.Is(err, natsclient.ErrNotFound) {
		return id, nil
	}
	if err != nil {
		return 0, err
	}
	var rec Rec
	if decodeJSON(st.Data, &rec) != nil || !same(rec["approval_binding"], map[string]any(orig)) {
		return 0, refuse("Message approval continuation is inconsistent.")
	}
	n, _ := rec.n("message_id")
	return n, nil
}

func actionScope(req Msg, operation, action, session string) string {
	vals := []any{}
	for _, f := range []string{"from", "from_session", "to", "to_session", "kind", "issue", "project", "lane_selector"} {
		vals = append(vals, nilIfMissing(req, f))
	}
	vals = append(vals, operation, strings.TrimSpace(action), session)
	return sha256hex(pack(vals))
}

func useSubject(binding Rec) string {
	orig := approvalBinding(binding)
	id, _ := orig.n("message_id")
	return "outcome._approval_use." + strconv.FormatInt(id, 10) + "." + orig.s("recipient")
}

type approvalUsed struct {
	ID       int64
	Status   string
	Sequence int64
}

func (e *Engine) approvalUse(ctx context.Context, binding Rec) (*approvalUsed, error) {
	saved, err := e.record(ctx, useSubject(binding))
	if err != nil || saved == nil {
		return nil, err
	}
	id, _ := saved.rec.n("message_id")
	req, _, err := e.getMsg(ctx, id)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, refuse("The request that used this approval is unavailable.")
	}
	idx, err := e.outcomeIndex(ctx, id, req, "")
	if err != nil {
		return nil, err
	}
	out := currentOutcome(id, req, idx)
	if out == nil {
		return nil, refuse("The approval's outcome is unavailable.")
	}
	seq, _ := out.i64("id")
	return &approvalUsed{id, out.str("status"), seq}, nil
}

// threadApproval finds the newest exact-action binding for this request's
// position in its thread.
func (e *Engine) threadApproval(ctx context.Context, id int64, req Msg, row, operation, action, session string) (Rec, error) {
	if req.has("topic") || !isRequest(req.str("kind")) || action == "" {
		return nil, nil
	}
	thread := id
	if t, ok := req.i64("thread"); ok && t != 0 {
		thread = t
	}
	scope := actionScope(req, operation, action, session)
	match := riskSubject("*", row) + "." + strconv.FormatInt(thread, 10) + "." + scope
	latest, err := e.JS.Last(ctx, StreamInbox, match)
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var binding Rec
	seq := uint64(thread) + 1
	for seq <= latest.Seq {
		saved := latest
		if seq != latest.Seq {
			if saved, err = e.JS.Next(ctx, StreamInbox, seq, match); err != nil {
				if errors.Is(err, natsclient.ErrNotFound) {
					break
				}
				return nil, err
			}
		}
		if saved.Seq > latest.Seq {
			break
		}
		var rec Rec
		if decodeJSON(saved.Data, &rec) != nil {
			return nil, refuse("Message action approval record is inconsistent.")
		}
		cand := approvalBinding(rec)
		if t, _ := cand.n("thread"); t != thread || cand.s("thread_scope") != scope || cand.s("recipient") != row {
			return nil, refuse("Message action approval record is inconsistent.")
		}
		cid, _ := cand.n("message_id")
		bid := int64(0)
		if binding != nil {
			bid, _ = binding.n("message_id")
		}
		if cid <= id && (binding == nil || cid > bid) {
			binding = cand
		}
		seq = saved.Seq + 1
	}
	if binding == nil {
		return nil, nil
	}
	used, err := e.approvalUse(ctx, binding)
	if err != nil {
		return nil, err
	}
	if used != nil && terminal(used.Status) && id > used.Sequence {
		return nil, nil
	}
	return binding, nil
}

var receiptID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)

// ReplyArgs are the validated arguments of agent_message_reply.
type ReplyArgs struct {
	ID                 int64
	Status, Note       string
	ApprovalCardID     *string
	CoveredBy          *int64
	ExecutionReceiptID *string
}

func projectReply(id int64, req Msg, created string, outcome Msg, returned *found) map[string]any {
	r := project(id, req, created)
	r["state"], r["note"] = outcome.str("status"), nilIfMissing(outcome, "note")
	oid, _ := outcome.i64("id")
	r["outcome_id"], r["responder"] = oid, outcome.str("from")
	for _, f := range []string{"execution_receipt_id", "approval_card_id", "covered_by"} {
		if v, ok := outcome.get(f); ok {
			r[f] = v
		} else {
			delete(r, f)
		}
	}
	if fs := outcome.str("from_session"); fs != "" {
		prov := outcome.str("session_provenance")
		if prov == "" {
			prov = "signed"
		}
		r["responder_session"], r["responder_session_provenance"], r["session_provenance"] = fs, prov, prov
	}
	if returned != nil {
		r["original_to"] = outcome.str("from") + "/" + returned.rec.s("original_session")
	}
	return r
}

// Reply records acknowledged, done or rejected against a request. It commits
// against the observed stream sequence, so a concurrent reply retries against
// fresh state and only one terminal outcome resolves the request. An identical
// reply is read-only. A high-risk request needs its approved card.
func (e *Engine) Reply(ctx context.Context, c Caller, a ReplyArgs, topicReader bool) (map[string]any, error) {
	row, session := c.Row, c.Session
	if a.Status != "acknowledged" && a.Status != "done" && a.Status != "rejected" || strings.TrimSpace(a.Note) == "" {
		return nil, refuse("use acknowledged, done or rejected with a nonempty note for a request you sent or received")
	}
	if a.ApprovalCardID != nil {
		if a.Status != "acknowledged" && a.Status != "done" {
			return nil, refuse("approval_card_id can only be supplied with acknowledged or done.")
		}
		if strings.TrimSpace(*a.ApprovalCardID) == "" {
			return nil, refuse("approval_card_id must be a nonempty string.")
		}
	}
	if a.ExecutionReceiptID != nil && (a.Status != "done" || a.CoveredBy != nil || !receiptID.MatchString(*a.ExecutionReceiptID)) {
		return nil, refuse("Cite a receipt identifier only when reporting your own completed work.")
	}
	if a.Status == "done" && a.ExecutionReceiptID != nil && e.Receipts != nil && regexp.MustCompile(`^[0-9a-fA-F]{32}$`).MatchString(*a.ExecutionReceiptID) {
		if res := e.Receipts(row, strings.ToLower(*a.ExecutionReceiptID)); res != "ok" {
			if res == "" {
				res = "no such receipt"
			}
			return nil, refuse("execution_receipt_id %s is not a committed action of yours (result: %s); cite the committed receipt, or reply rejected. Nothing was stored.", *a.ExecutionReceiptID, res)
		}
	}
	provenance := ""
	if c.Provenance == "declared" {
		provenance = "declared"
	}
	generation := ""
	if provenance == "declared" {
		generation = c.Generation
	}
	ctx = natsclient.WithBudget(ctx, ReplyTimeout)
	ctx, tr := withTracker(ctx)
	id := a.ID
	for {
		revision, err := e.lastSeq(ctx)
		if err != nil {
			return nil, err
		}
		original, err := e.getStored(ctx, id)
		if err != nil {
			return nil, err
		}
		var req, persisted Msg
		if original != nil {
			if req, err = unpack(original.Data, original.Header); err != nil {
				return nil, refuse("message %d is not a request", id)
			}
		}
		persisted = req
		topic := ""
		if req != nil {
			topic = req.str("topic")
		}
		var returned *found
		withdrawal := false
		if req != nil && topic == "" && req.str("to") == row && req.str("from") == row && terminal(a.Status) && isRequest(req.str("kind")) {
			if withdrawal, err = e.senderWithdraws(ctx, row, session, id, req); err != nil {
				return nil, err
			}
		}
		if req != nil && topic == "" && req.str("to") == row && !withdrawal && isRequest(req.str("kind")) {
			if req, returned, err = e.recipientRequest(ctx, row, session, provenance, id, req, int64(original.Seq), generation); err != nil {
				return nil, err
			}
		}
		visible := false
		if req != nil && isRequest(req.str("kind")) {
			if topic != "" && hasPrefixAny(topic, "topic.", "platform.") && topicReader {
				visible, err = e.subscribed(ctx, row, topic)
				if err != nil {
					return nil, err
				}
			}
			if !visible {
				if visible, err = e.visibleTo(ctx, id, req, row, session); err != nil {
					return nil, err
				}
			}
		}
		if !visible {
			return nil, refuse("message %d is not a request", id)
		}
		created := original.Time
		createdAt := isoformat(created)
		if v := req.str("created_at"); v != "" {
			createdAt = v
		}
		if req.has("issue") {
			return nil, refuse("Externally tracked issues cannot be resolved here.")
		}
		recipient := (topic != "" && req.str("from") != row || req.str("to") == row) && !withdrawal
		if recipient && req.str("to_session") != "" && req.str("to_session") != session {
			return nil, refuse("request is addressed to a different session")
		}
		if !recipient && !(req.str("from") == row && terminal(a.Status)) {
			return nil, refuse("only the recipient may reply; the sender may withdraw with done or rejected")
		}
		if a.ApprovalCardID != nil && !recipient {
			return nil, refuse("Only the recipient can supply approval_card_id.")
		}
		outcomes, err := e.outcomeIndex(ctx, id, req, row)
		if err != nil {
			return nil, err
		}
		prior := outcomes[okey{author: row}]
		if a.ExecutionReceiptID != nil && !recipient {
			return nil, refuse("Only the recipient can cite an execution receipt.")
		}
		if prior != nil && prior.str("status") == a.Status &&
			strOf(prior, "approval_card_id") == strPtr(a.ApprovalCardID) && int64Of(prior, "covered_by") == int64Ptr(a.CoveredBy) &&
			strOf(prior, "execution_receipt_id") == strPtr(a.ExecutionReceiptID) &&
			(prior.str("note") == a.Note || a.Status == "acknowledged" && a.ApprovalCardID != nil) {
			out := projectReply(id, req, createdAt, prior, returned)
			out["duplicate"] = true
			return out, nil
		}
		current := currentOutcome(id, req, outcomes)
		var binding Rec
		var approvalMarker *struct {
			subject string
			use     map[string]any
		}
		if a.CoveredBy != nil && (!recipient || a.Status != "done" || a.ApprovalCardID == nil) {
			return nil, refuse("Only a recipient can close a covered follow-up using its approved card.")
		}
		if recipient && (a.Status == "acknowledged" || a.Status == "done") {
			if binding, err = e.savedRisk(ctx, id, row); err != nil {
				return nil, err
			}
			operation := req.str("operation")
			if binding == nil && a.ApprovalCardID != nil && operation != "" {
				if binding, err = e.threadApproval(ctx, id, req, row, operation, req.str("requested_action"), session); err != nil {
					return nil, err
				}
			}
			if binding != nil || riskLevel(operation) != "low" || a.ApprovalCardID != nil {
				if a.ApprovalCardID == nil {
					return nil, refuse("This operation requires an approval service and is unavailable in standalone mode.")
				}
				if binding == nil || e.Approvals == nil || binding.s("recipient_session") != session {
					return nil, refuse("The card does not match this message-originated request.")
				}
				orig := approvalBinding(binding)
				if orig["thread"] == nil {
					if owner, err := e.approvalOwner(ctx, binding); err != nil {
						return nil, err
					} else if owner != id {
						return nil, refuse("The approval now belongs to the linked resend.")
					}
				}
				if orig.s("credential_caller") != "" && a.Status != "done" {
					return nil, refuse("This operation requires an external approval receipt.")
				}
				if err := e.Approvals.Check(ctx, row, map[string]any(binding), *a.ApprovalCardID); err != nil {
					return nil, err
				}
				if orig["thread"] != nil {
					used, err := e.approvalUse(ctx, binding)
					if err != nil {
						return nil, err
					}
					switch {
					case a.CoveredBy != nil:
						if used == nil || used.ID != *a.CoveredBy || *a.CoveredBy == id || used.Status != "done" || id > used.Sequence {
							return nil, refuse("Only a pending follow-up to the completed exact action is covered.")
						}
					case used != nil && used.ID != id:
						return nil, refuse("The approval was used by request %d. Read that request before proceeding.", used.ID)
					case used == nil:
						approvalMarker = &struct {
							subject string
							use     map[string]any
						}{useSubject(binding), map[string]any{"message_id": id}}
					}
				} else if a.CoveredBy != nil {
					return nil, refuse("This card does not cover a follow-up.")
				}
			}
		}
		if current != nil && terminal(current.str("status")) {
			return nil, refuse("request already resolved; read its status before proceeding")
		}
		to := req.str("to")
		if recipient || topic != "" {
			to = req.str("from")
		}
		thread := id
		if t, ok := req.i64("thread"); ok && t != 0 {
			thread = t
		}
		outcome := Msg{{"kind", "outcome"}, {"from", row}, {"to", to}, {"subject", req.str("subject")}, {"reply_to", id},
			{"status", a.Status}, {"note", a.Note}, {"thread", thread}}
		if a.ExecutionReceiptID != nil {
			outcome.set("execution_receipt_id", *a.ExecutionReceiptID)
		}
		if binding != nil {
			outcome.set("approval_card_id", *a.ApprovalCardID)
		}
		if a.CoveredBy != nil {
			outcome.set("covered_by", *a.CoveredBy)
		}
		if recipient && req.str("from_session") != "" {
			outcome.set("to_session", req.str("from_session"))
		} else if !recipient && req.str("to_session") != "" {
			outcome.set("to_session", req.str("to_session"))
		}
		if session != "" {
			outcome.set("from_session", session)
			if provenance != "" {
				outcome.set("session_provenance", provenance)
			}
		}
		key := sha256hex(pack(outcome))
		body, headers := wire(outcome, int64(revision)+1, thread)
		headers["Nats-Msg-Id"] = key
		suffix := row
		if topic != "" {
			suffix = "_topic"
		}
		index := "outcome._result." + strconv.FormatInt(id, 10) + "." + suffix
		marker := map[string]string{"v": "1", "kind": "index", "outcome-seq": strconv.FormatUint(revision+1, 10)}
		records := []natsclientRecord{{Subject: subject("outcome", to, row), Data: body, Header: headers}}
		if topic != "" {
			records = append(records, natsclientRecord{Subject: index + "." + row, Data: []byte(a.Status), Header: marker})
		}
		if terminal(a.Status) && persisted.str("deadline") != "" {
			records = append(records, natsclientRecord{Subject: cancellationSubject(persisted), Data: []byte("cancelled"), Header: map[string]string{"v": "1", "kind": "index"}})
		}
		if approvalMarker != nil {
			records = append(records, natsclientRecord{Subject: approvalMarker.subject, Data: pack(approvalMarker.use)})
		}
		records = append(records, natsclientRecord{Subject: index, Data: []byte(a.Status), Header: marker})
		tr.started.Store(true)
		_, err = e.JS.Commit(ctx, revision, records, nil)
		if err != nil {
			var api *natsclient.APIError
			switch {
			case natsclient.IsWrongLastSequence(err):
				continue // a concurrent writer moved the stream; retry against fresh state
			case errors.As(err, &api):
				return nil, refuse("JetStream rejected the reply; reply was not stored")
			default:
				// No commit acknowledgement: the expected sequence fixes this
				// outcome's position, so reading that exact record decides it.
				stored, rerr := e.storedAt(ctx, int64(revision)+1)
				if rerr != nil {
					return nil, err
				}
				decoded, uerr := unpack(stored.Data, stored.Header)
				if uerr != nil {
					return nil, err
				}
				for _, f := range outcome {
					got, _ := decoded.get(f.K)
					if !same(got, f.V) {
						return nil, err
					}
				}
			}
		}
		if terminal(a.Status) {
			e.cancelConfirmedReply(ctx, persisted)
		}
		outcome = append(outcome, kv{"id", int64(revision) + 1})
		return projectReply(id, req, createdAt, outcome, returned), nil
	}
}

type natsclientRecord = natsclient.Record

func strOf(m Msg, k string) string { return m.str(k) }
func strPtr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
func int64Of(m Msg, k string) int64 { n, _ := m.i64(k); return n }
func int64Ptr(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
