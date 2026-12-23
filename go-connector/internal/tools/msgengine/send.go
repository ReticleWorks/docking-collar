package msgengine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

// storedRef locates a committed request.
type storedRef struct {
	Seq       int64
	Created   string
	Duplicate bool
}

type stopReq struct {
	ID  int64
	Msg Msg
}

func (e *Engine) deadlineStamp(seconds float64) string {
	t := e.now().Add(time.Duration(seconds * float64(time.Second)))
	return strings.Replace(isoformat(t), "+00:00", "Z", 1)
}

func scheduleSubject(sender, key, recipient, session, fingerprint string) string {
	suffix := ""
	if session != "" {
		suffix = "." + shaHex(session)
	}
	if fingerprint != "" {
		suffix += "." + fingerprint
	}
	return "sched." + sender + "." + key + "." + recipient + suffix
}

func cancellationSubject(req Msg) string {
	target := req.str("to")
	if target == "" {
		target = req.str("topic")
	}
	return "outcome._cancel." + sha256hex(pack([]any{req.str("from"), req.str("request_id"), target, nilIfMissing(req, "to_session")}))
}

// schedule stores the request's deadline notice on the scheduler stream,
// keyed so a repeat returns the first deadline and a changed digest refuses.
func (e *Engine) schedule(ctx context.Context, sender string, m Msg, key, fingerprint string) (string, error) {
	recipient := m.str("to")
	if recipient == "" {
		recipient = m.str("topic")
	}
	subj := scheduleSubject(sender, key, recipient, m.str("to_session"), fingerprint)
	existing := func() (string, error) {
		saved, err := e.JS.Last(ctx, StreamSched, subj)
		if errors.Is(err, natsclient.ErrNotFound) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if saved.Header["request-fingerprint"] != fingerprint {
			return "", &RequestKeyMismatch{RequestError{"request_key was already used with different message content"}}
		}
		return saved.Header["deadline"], nil
	}
	if prior, err := existing(); err != nil || prior != "" {
		return prior, err
	}
	seconds, _ := m.f64("deadline_seconds")
	deadline := e.deadlineStamp(seconds)
	h := map[string]string{"v": "1", "kind": "timeout", "from": "system", "to": sender, "request-id": key, "recipient": recipient,
		"deadline": deadline, "cancel-subject": cancellationSubject(m), "subject-b64": b64("Request deadline passed"),
		"request-fingerprint": fingerprint, "Nats-Schedule": "@at " + deadline, "Nats-Schedule-Target": "fire." + sender,
		"Nats-Expected-Last-Subject-Sequence": "0"}
	if s := m.str("from_session"); s != "" {
		h["to-session-b64"] = b64(s)
	}
	if s := m.str("to_session"); s != "" {
		h["recipient-session-b64"] = b64(s)
	}
	markStarted(ctx)
	if _, err := e.JS.Publish(ctx, subj, []byte("Request deadline passed"), h); err != nil {
		if natsclient.IsWrongLastSequence(err) {
			if prior, err := existing(); err != nil || prior != "" {
				return prior, err
			}
		}
		return "", err
	}
	return deadline, nil
}

// cancelSchedule purges a request's deadline notice. An already-purged
// schedule is not an error.
func (e *Engine) cancelSchedule(ctx context.Context, req Msg) error {
	if req.str("deadline") == "" {
		return nil
	}
	recipient := req.str("to")
	if recipient == "" {
		recipient = req.str("topic")
	}
	name := scheduleSubject(req.str("from"), req.str("request_id"), recipient, req.str("to_session"), req.str("request_fingerprint"))
	saved, err := e.JS.Last(ctx, StreamSched, name)
	if errors.Is(err, natsclient.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	markStarted(ctx)
	_, err = e.JS.Publish(ctx, "sched.cancel."+req.str("from")+"."+req.str("request_id")+"."+recipient, nil, map[string]string{
		"Nats-Scheduler": name, "Nats-Schedule-Next": "purge",
		"Nats-Expected-Last-Subject-Sequence":         strconv.FormatUint(saved.Seq, 10),
		"Nats-Expected-Last-Subject-Sequence-Subject": name})
	var api *natsclient.APIError
	if errors.As(err, &api) && api.ErrCode == natsclient.ErrWrongLastSequence {
		return nil
	}
	return err
}

// cancelConfirmedReply is best-effort: the cancellation marker committed with
// the reply already makes readers honor it.
func (e *Engine) cancelConfirmedReply(ctx context.Context, req Msg) {
	_ = e.cancelSchedule(ctx, req)
}

func target(m Msg) string {
	if t := m.str("topic"); t != "" {
		return "outcome._topic." + t
	}
	return ""
}

func recipientKey(m Msg) string {
	if t := m.str("topic"); t != "" {
		return t
	}
	return m.str("to")
}

func (e *Engine) targetSubject(m Msg, sender string) string {
	if t := target(m); t != "" {
		return t
	}
	return subject("dm", m.str("to"), sender)
}

// publishRequests stores requests as one atomic group with a keyed replay
// marker in the same batch. A repeat of the same key and content returns the
// first stored sequences (duplicate); the same key with other content is
// refused. Sends may overlap: the commit is fenced on the stream revision and
// retried on a lost race.
func (e *Engine) publishRequests(ctx context.Context, sender string, requests []*Msg, key string, stop *stopReq, guard func(context.Context) error) ([]storedRef, error) {
	index := "outcome._keys." + sender + "." + key
	stripped := make([]any, len(requests))
	for i, r := range requests {
		stripped[i] = r.without("refs")
	}
	digest := []byte(sha256hex(pack(stripped)))

	existing := func() ([]storedRef, error) {
		marker, err := e.JS.Last(ctx, StreamInbox, index)
		if errors.Is(err, natsclient.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if string(marker.Data) != string(digest) {
			return nil, &RequestKeyMismatch{RequestError{"request_key was already used with different message content"}}
		}
		extra, _ := strconv.Atoi(marker.Header["extra-parts"])
		var out []storedRef
		for i, req := range requests {
			item, err := e.storedAt(ctx, int64(marker.Seq)-int64(len(requests))-int64(extra)+int64(i))
			if errors.Is(err, natsclient.ErrNotFound) {
				return nil, refuse("this request_key sent a notice that has expired; use a new request_key")
			}
			if err != nil {
				return nil, err
			}
			decoded, err := unpack(item.Data, item.Header)
			if err != nil {
				return nil, err
			}
			want := target(*req)
			if want == "" {
				want = subject("dm", req.str("to"), sender)
			}
			if item.Subject != want {
				return nil, fmt.Errorf("request key index is inconsistent")
			}
			for _, kv := range *req {
				if kv.K == "refs" {
					continue
				}
				got, _ := decoded.get(kv.K)
				if !same(got, kv.V) {
					return nil, fmt.Errorf("request key index is inconsistent")
				}
			}
			if refs, _ := decoded.get("refs"); refs != nil && !emptyRefs(refs) {
				req.set("refs", refs)
			} else {
				*req = req.without("refs")
			}
			for _, f := range []string{"thread", "deadline"} {
				if v, ok := decoded.get(f); ok && !req.has(f) {
					req.set(f, v)
				}
			}
			out = append(out, storedRef{int64(item.Seq), isoformat(item.Time), true})
		}
		return out, nil
	}

	for {
		prior, err := existing()
		if err != nil {
			return nil, err
		}
		if prior != nil {
			if stop != nil && !stop.Msg.has("issue") {
				if err := e.cancelSchedule(ctx, stop.Msg); err != nil {
					return nil, err
				}
			}
			return prior, nil
		}
		revision, err := e.lastSeq(ctx)
		if err != nil {
			return nil, err
		}
		if guard != nil {
			if err := guard(ctx); err != nil {
				return nil, err
			}
		}
		var extras []natsclient.Record
		if stop != nil && !stop.Msg.has("issue") {
			idx, err := e.outcomeIndex(ctx, stop.ID, stop.Msg, sender)
			if err != nil {
				return nil, err
			}
			if out := currentOutcome(stop.ID, stop.Msg, idx); out != nil && terminal(out.str("status")) {
				return nil, refuse("request already resolved; read its status before proceeding")
			}
			thread := stop.ID
			if t, ok := stop.Msg.i64("thread"); ok && t != 0 {
				thread = t
			}
			answer := Msg{{"kind", "outcome"}, {"from", sender}, {"to", stop.Msg.str("from")}, {"subject", stop.Msg.str("subject")},
				{"reply_to", stop.ID}, {"status", "rejected"}, {"note", "stopped by " + sender}, {"thread", thread}}
			if s := stop.Msg.str("from_session"); s != "" {
				answer.set("to_session", s)
			}
			if s := requests[0].str("from_session"); s != "" {
				answer.set("from_session", s)
				prov := requests[0].str("session_provenance")
				if prov == "" {
					prov = "signed"
				}
				answer.set("session_provenance", prov)
			}
			outcomeSeq := int64(revision) + int64(len(requests)) + 1
			body, headers := wire(answer, outcomeSeq, thread)
			extras = append(extras, natsclient.Record{Subject: subject("outcome", answer.str("to"), sender), Data: body, Header: headers})
			suffix := "_stop"
			if stop.Msg.has("topic") {
				suffix = "_topic"
			}
			resultIndex := "outcome._result." + strconv.FormatInt(stop.ID, 10) + "." + suffix
			marker := map[string]string{"v": "1", "kind": "index", "outcome-seq": strconv.FormatInt(outcomeSeq, 10)}
			if stop.Msg.has("topic") {
				extras = append(extras, natsclient.Record{Subject: resultIndex + "." + sender, Data: []byte("rejected"), Header: marker})
			}
			extras = append(extras, natsclient.Record{Subject: resultIndex, Data: []byte("rejected"), Header: marker})
			if stop.Msg.str("deadline") != "" {
				extras = append(extras, natsclient.Record{Subject: cancellationSubject(stop.Msg), Data: []byte("cancelled"), Header: map[string]string{"v": "1", "kind": "index"}})
			}
		}
		for _, req := range requests {
			if _, ok := req.f64("deadline_seconds"); ok && req.has("deadline_seconds") && !req.has("issue") && !req.has("deadline") {
				req.set("request_fingerprint", string(digest))
				deadline, err := e.schedule(ctx, sender, *req, key, string(digest))
				if err != nil {
					return nil, err
				}
				req.set("deadline", deadline)
			}
		}
		var records []natsclient.Record
		for i, req := range requests {
			thread := int64(revision) + 1
			if t, ok := req.i64("thread"); ok && t != 0 {
				thread = t
			}
			body, headers := wire(*req, int64(revision)+int64(i)+1, thread)
			headers["Nats-Msg-Id"] = sha256hex(pack([]any{key, recipientKey(*req), nilIfMissing(*req, "to_session")}))
			records = append(records, natsclient.Record{Subject: e.targetSubject(*req, sender), Data: body, Header: headers})
		}
		records = append(records, extras...)
		records = append(records, natsclient.Record{Subject: index, Data: digest, Header: map[string]string{"v": "1", "kind": "index",
			"parts": strconv.Itoa(len(requests)), "extra-parts": strconv.Itoa(len(extras)), "Nats-Expected-Last-Subject-Sequence": "0"}})
		markStarted(ctx)
		committed, err := e.JS.Commit(ctx, revision, records, nil)
		if err != nil {
			if natsclient.IsWrongLastSequence(err) {
				continue // another write landed first, or the keyed marker now exists: re-check and retry
			}
			var api *natsclient.APIError
			if errors.As(err, &api) {
				if prior, perr := existing(); perr != nil || prior != nil {
					return prior, perr
				}
			}
			return nil, err
		}
		start := int64(committed) - int64(len(requests)) - int64(len(extras))
		var out []storedRef
		for i, req := range requests {
			item, err := e.storedAt(ctx, start+int64(i))
			if err != nil {
				return nil, err
			}
			decoded, err := unpack(item.Data, item.Header)
			if err != nil {
				return nil, err
			}
			if v, ok := decoded.get("thread"); ok && !req.has("thread") {
				req.set("thread", v)
			}
			out = append(out, storedRef{int64(item.Seq), isoformat(item.Time), false})
		}
		if stop != nil && !stop.Msg.has("issue") {
			if err := e.cancelSchedule(ctx, stop.Msg); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
}

// SendArgs are the validated arguments of agent_message_send.
type SendArgs struct {
	To              []string
	ToIsList        bool
	Topic           string
	Subject, Body   string
	ReplyTo         *int64
	RequestKey      string
	DeadlineSeconds *float64
	Kind            string
	Issue, Project  string
	ExpiresSeconds  *float64
	Operation       string
	RequestedAction string
}

var sendKinds = map[string]bool{"request": true, "question": true, "notice": true, "answer": true, "stop": true}

// Send validates and stores a message. Nothing here refuses after a write
// began: a failure past the first JetStream write is reported as an unknown
// outcome by the caller so the same request_key is retried, not replaced.
func (e *Engine) Send(ctx context.Context, c Caller, a SendArgs) (map[string]any, error) {
	sender := c.Row
	if !e.Dir.MessagesGranted(sender) {
		return nil, e.noGrant("caller", sender)
	}
	targets := append([]string(nil), a.To...)
	if a.Topic != "" {
		if len(a.To) != 0 {
			return nil, refuse("use either to or topic")
		}
		if !validTopic(a.Topic) || strings.ContainsAny(a.Topic, "*>") || !(strings.HasPrefix(a.Topic, "topic.") || a.Topic == "platform.maintenance") {
			return nil, refuse("publish to topic.<name> or the granted platform.maintenance topic")
		}
		if a.Topic == "platform.maintenance" && !e.Dir.PlatformPublish(sender) {
			return nil, refuse("platform.maintenance requires its publication grant")
		}
	} else {
		if len(targets) == 0 {
			return nil, refuse("at least one recipient is required")
		}
		for _, t := range targets {
			if strings.TrimSpace(t) == "" {
				return nil, refuse("at least one recipient is required")
			}
		}
		set := map[string]bool{}
		for _, t := range targets {
			if strings.Contains(t, "/") || strings.HasPrefix(t, "lane:") {
				return nil, refuse("use a mailbox name as the recipient")
			}
			name := e.Dir.Resolve(t)
			if name == "" {
				return nil, refuse("unknown recipient")
			}
			set[name] = true
		}
		targets = targets[:0]
		for t := range set {
			targets = append(targets, t)
		}
		sort.Strings(targets)
		var missing []string
		seen := map[string]bool{}
		for _, t := range targets {
			row, _, _ := strings.Cut(t, "/")
			if !seen[row] && (!e.Dir.Known(row) || !e.Dir.MessagesGranted(row)) {
				missing = append(missing, row)
			}
			seen[row] = true
		}
		if len(missing) != 0 {
			return nil, e.noGrant("recipient", missing...)
		}
	}
	if strings.TrimSpace(a.Subject) == "" || strings.TrimSpace(a.Body) == "" {
		return nil, refuse("subject and body must be nonempty")
	}
	kind := a.Kind
	if kind == "" {
		kind = "request"
	}
	if !sendKinds[kind] {
		return nil, refuse("kind must be request, question, notice, answer or stop")
	}
	action := strings.TrimSpace(a.RequestedAction)
	if a.Operation != "" && (!validOperation(a.Operation) || action == "") {
		return nil, refuse("For a declared message action, use a supported operation and a specific requested_action.")
	}
	if action != "" && a.Operation == "" {
		return nil, refuse("Set operation when declaring requested_action.")
	}
	var expires int64
	if a.ExpiresSeconds != nil {
		if kind != "notice" {
			return nil, refuse("expires_seconds is valid only with kind=notice")
		}
		if math.IsNaN(*a.ExpiresSeconds) || math.IsInf(*a.ExpiresSeconds, 0) || *a.ExpiresSeconds <= 0 {
			return nil, refuse("expires_seconds must be a finite number above zero")
		}
		expires = int64(math.Ceil(*a.ExpiresSeconds))
	}
	if strings.ContainsAny(a.Issue, "\r\n") || strings.ContainsAny(a.Project, "\r\n") {
		return nil, refuse("issue and project must not contain line breaks")
	}
	if a.Issue != "" {
		return nil, refuse("external issue tracking is unavailable")
	}
	var deadline *float64
	if a.DeadlineSeconds != nil {
		d := *a.DeadlineSeconds
		if math.IsNaN(d) || math.IsInf(d, 0) || d < 0 {
			return nil, refuse("deadline_seconds must be a finite nonnegative number")
		}
		deadline = &d
	} else if kind == "request" || kind == "question" {
		d := float64(DefaultDeadline)
		deadline = &d
	}
	deadlineValue := func() any {
		if deadline == nil {
			return nil
		}
		if a.DeadlineSeconds == nil {
			return int64(DefaultDeadline)
		}
		return pyFloat(*deadline)
	}
	declared := ""
	if c.Provenance == "declared" {
		declared = "declared"
	}
	senderSession := c.Session
	generation := ""
	if c.Provenance == "declared" {
		generation = c.Generation
	}
	nonce := requestKey(sender, a.RequestKey)
	canStop := e.Dir.Admin(sender)

	// A request or notice binds to a stored parent: visibility and threading.
	var parent Msg
	var thread, hops int64 = 0, 1
	var resolvedStatus string
	var guard func(context.Context) error
	if a.ReplyTo != nil {
		var err error
		parent, _, err = e.getMsg(ctx, *a.ReplyTo)
		if err != nil {
			return nil, err
		}
		id := *a.ReplyTo
		switch {
		case kind == "stop":
			if parent == nil || !isRequest(parent.str("kind")) || sender != parent.str("from") && !canStop {
				return nil, refuse("message %d is not a request you may stop", id)
			}
		case parent == nil:
			return nil, refuse("message %d is not visible to %s", id, sender)
		case a.Topic != "":
			ok, err := e.visibleTo(ctx, id, parent, sender, senderSession)
			if err != nil {
				return nil, err
			}
			if !ok && parent.str("topic") != a.Topic {
				return nil, refuse("message %d is not visible to %s", id, sender)
			}
		case sender != parent.str("from") && sender != parent.str("to"):
			return nil, refuse("message %d is not visible to %s", id, sender)
		case sender != parent.str("from") && sender == parent.str("to") && isRequest(parent.str("kind")) && declared == "declared":
			guard = func(ctx context.Context) error {
				saved, err := e.getStored(ctx, id)
				if err != nil {
					return err
				}
				if saved == nil {
					return refuse("message %d is not visible to %s", id, sender)
				}
				original, err := unpack(saved.Data, saved.Header)
				if err != nil {
					return err
				}
				_, _, err = e.recipientRequest(ctx, sender, senderSession, declared, id, original, int64(saved.Seq), generation)
				return err
			}
		case sender != parent.str("from") && parent.str("to_session") != "" && parent.str("to_session") != senderSession:
			return nil, refuse("message %d is not visible to %s", id, sender)
		}
		thread = id
		if t, ok := parent.i64("thread"); ok && t != 0 {
			thread = t
		}
		ph := int64(1)
		if h, ok := parent.i64("hops"); ok && h != 0 {
			ph = h
		}
		hops = ph + 1
		if a.Topic == "" && kind != "stop" && parent.str("to") == sender && !parent.has("issue") && isRequest(parent.str("kind")) {
			if idx, err := e.outcomeIndex(ctx, id, parent, sender); err == nil {
				if prior := idx[okey{author: sender}]; prior != nil && terminal(prior.str("status")) {
					resolvedStatus = prior.str("status")
				}
			}
		}
	} else if kind == "stop" {
		return nil, refuse("a stop must name the request in reply_to")
	}
	var replyTo any
	if a.ReplyTo != nil {
		replyTo = *a.ReplyTo
	}
	base := func(extra ...kv) Msg {
		m := Msg{{"kind", kind}, {"request_id", nonce}, {"from", sender}}
		m = append(m, extra...)
		m = append(m, kv{"subject", a.Subject}, kv{"body", a.Body}, kv{"reply_to", replyTo}, kv{"hops", hops}, kv{"deadline_seconds", deadlineValue()})
		return m
	}
	var stop *stopReq
	if kind == "stop" && a.ReplyTo != nil {
		stop = &stopReq{*a.ReplyTo, parent}
	}
	tctx, tr := withTracker(ctx)
	_ = tr
	ctx = tctx

	if a.Topic != "" {
		m := base(kv{"topic", a.Topic})
		if a.Operation != "" {
			m.set("operation", a.Operation)
			m.set("requested_action", action)
		}
		if senderSession != "" {
			m.set("from_session", senderSession)
			if declared != "" {
				m.set("session_provenance", declared)
			}
		}
		if expires != 0 {
			m.set("expires_seconds", expires)
		}
		if thread != 0 {
			m.set("thread", thread)
		}
		if a.Issue != "" {
			m.set("issue", a.Issue)
		}
		if a.Project != "" {
			m.set("project", a.Project)
		}
		stored, err := e.publishRequests(ctx, sender, []*Msg{&m}, nonce, stop, nil)
		if err != nil {
			return nil, err
		}
		out := project(stored[0].Seq, m, stored[0].Created)
		out["duplicate"] = stored[0].Duplicate
		if adv := advice(kind, a.Subject, a.Body, nil); len(adv) != 0 {
			out["advice"] = adv
		}
		return out, nil
	}

	// Rows the send addresses, with the reply-follows-session rule applied.
	recipients := replyRecipients(sender, senderSession, targets, parent)
	var requests []*Msg
	var stamped map[string][]any
	var notes map[string][]string
	if f := e.Files; f != nil {
		rows := map[string]bool{}
		for _, r := range recipients {
			row, _, _ := strings.Cut(r, "/")
			rows[row] = true
		}
		stamped, notes = e.linkRefs(ctx, sender, sortedKeys(rows), a.Body)
	}
	for _, r := range recipients {
		row, sess, cut := strings.Cut(r, "/")
		m := base(kv{"to", row})
		if a.Operation != "" {
			m.set("operation", a.Operation)
			m.set("requested_action", action)
		}
		if cut {
			m.set("to_session", sess)
		}
		if senderSession != "" {
			m.set("from_session", senderSession)
			if declared != "" {
				m.set("session_provenance", declared)
			}
		}
		if refs := stamped[row]; len(refs) != 0 {
			m.set("refs", refs)
		}
		if expires != 0 {
			m.set("expires_seconds", expires)
		}
		if a.Issue != "" {
			m.set("issue", a.Issue)
		}
		if a.Project != "" {
			m.set("project", a.Project)
		}
		if thread != 0 {
			m.set("thread", thread)
		}
		requests = append(requests, &m)
	}
	var storedRefs []storedRef
	var err error
	if guard != nil {
		storedRefs, err = e.publishRequests(ctx, sender, requests, nonce, stop, guard)
	} else {
		storedRefs, err = e.publishRequests(ctx, sender, requests, nonce, stop, nil)
	}
	if err != nil {
		return nil, err
	}
	general := advice(kind, a.Subject, a.Body, links(a.Body, e.viewer()))
	items := make([]map[string]any, len(requests))
	for i, r := range requests {
		item := project(storedRefs[i].Seq, *r, storedRefs[i].Created)
		item["duplicate"] = storedRefs[i].Duplicate
		if resolvedStatus != "" && !storedRefs[i].Duplicate {
			item["parent_resolved"] = resolvedStatus
		}
		items[i] = item
	}
	for _, item := range items {
		row, _, _ := strings.Cut(item["to"].(string), "/")
		adv := append([]string{}, general...)
		adv = append(adv, notes[row]...)
		if pr, ok := item["parent_resolved"].(string); ok {
			delete(item, "parent_resolved")
			adv = append(adv, fmt.Sprintf("message %d is already %s by your row; reply_to does not reopen it. Read its state before a dependent reply or notice", *a.ReplyTo, pr))
		}
		if len(adv) != 0 {
			item["advice"] = adv
		}
		e.annotateDelivery(ctx, kind, item)
	}
	if a.ToIsList {
		return map[string]any{"messages": items, "duplicate": items[0]["duplicate"]}, nil
	}
	return items[0], nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (e *Engine) noGrant(role string, names ...string) error {
	var parts []string
	for _, n := range names {
		if e.Dir.Known(n) {
			parts = append(parts, "row "+n+": messages grant not active")
		} else {
			parts = append(parts, "row "+n+": not a configured row")
		}
	}
	return refuse("%s has no active messages grant (%s). connector_capabilities shows the row's current grants.", role, strings.Join(parts, "; "))
}

// replyRecipients: a row-only reply follows the other party's original
// session when one was declared.
func replyRecipients(sender, senderSession string, recipients []string, parent Msg) []string {
	if parent == nil {
		return recipients
	}
	fromRecipient := sender == parent.str("to") &&
		(sender != parent.str("from") || parent.str("to_session") == "" || parent.str("to_session") == senderSession)
	opposite := [2]string{parent.str("to"), parent.str("to_session")}
	if fromRecipient {
		opposite = [2]string{parent.str("from"), parent.str("from_session")}
	}
	set := map[string]bool{}
	for _, r := range recipients {
		if !strings.Contains(r, "/") && r == opposite[0] && opposite[1] != "" {
			r += "/" + opposite[1]
		}
		set[r] = true
	}
	return sortedKeys(set)
}

// annotateDelivery adds the wake and live-session facts a sender needs to
// know whether anyone will read the message.
func (e *Engine) annotateDelivery(ctx context.Context, kind string, item map[string]any) {
	to, _ := item["to"].(string)
	row, sess, addressed := strings.Cut(to, "/")
	item["wake_class"], item["wake_status"] = "UNKNOWN", "UNKNOWN"
	if e.Wake != nil {
		if info := e.Wake.Classes(ctx, []string{row})[row]; info != nil {
			for k, v := range info {
				item[k] = v
			}
		}
	}
	if !addressed {
		return
	}
	status, err := e.sessionStatus(ctx, row, sess)
	if err != nil {
		status = "UNKNOWN"
	}
	item["session_status"] = status
	switch status {
	case "UNOBSERVED", "ended":
		triage := isRequest(kind) && (status == "ended" || item["session_provenance"] == "declared")
		item["delivered"], item["target_not_live"] = false, true
		var advice string
		if triage {
			item["fell_back_to"] = "row triage"
			advice = fmt.Sprintf("NOT DELIVERED: session %s is %s. It falls to row triage; a live session of that row must claim it. Withdraw it or send to another session if you need it handled.", to, status)
		} else {
			item["fell_back_to"] = nil
			advice = fmt.Sprintf("NOT DELIVERED: session %s is %s. Nothing offers it to row triage (only a request or question to an ended or declared session is); send it to a live session or the row.", to, status)
		}
		item["advice"] = append(adviceList(item), advice)
	case "unregistered":
		item["delivered"], item["target_not_live"], item["fell_back_to"] = false, true, nil
		item["advice"] = append(adviceList(item), fmt.Sprintf("NOT DELIVERED: no session %s is registered, so no session will read it and nothing offers it to row triage.", to))
	case "UNKNOWN":
		item["delivered"] = "UNKNOWN"
	}
}

func adviceList(item map[string]any) []string {
	list, _ := item["advice"].([]string)
	return list
}
