package msgengine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

const approvalWakeSubject = "card._internal.permissions-wake"

func noticeConsumer(stream, row string) string {
	return "NOTICE_" + stream + "_" + hex.EncodeToString([]byte(row))
}
func mailboxConsumer(row string) string { return "MESSAGE_" + hex.EncodeToString([]byte(row)) }

// topicMatches reports whether a subscription pattern covers a subject.
func topicMatches(pattern, subj string) bool {
	p, s := strings.Split(pattern, "."), strings.Split(subj, ".")
	for i, tok := range p {
		if tok == ">" {
			return i < len(s)
		}
		if i >= len(s) || tok != "*" && tok != s[i] {
			return false
		}
	}
	return len(p) == len(s)
}

// covers reports whether pattern matches every subject other matches.
func covers(pattern, other string) bool {
	l, r := strings.Split(pattern, "."), strings.Split(other, ".")
	for i, tok := range l {
		if tok == ">" {
			return i < len(r)
		}
		if i >= len(r) || tok != "*" && tok != r[i] {
			return false
		}
		if tok == "*" && r[i] == ">" {
			return false
		}
	}
	return len(l) == len(r)
}

// consumerFilters keeps the non-overlapping subscription filters: a consumer
// refuses overlapping subjects, and the full set is kept in metadata so
// removing a wildcard restores the narrower subscriptions.
func consumerFilters(stream, row string, topics []string) []string {
	wanted := map[string]bool{}
	for _, t := range topics {
		wanted[t] = true
	}
	if len(wanted) == 0 {
		wanted["topic._empty."+hex.EncodeToString([]byte(row))] = true
	}
	all := sortedKeys(wanted)
	var keep []string
	for _, v := range all {
		covered := false
		for _, o := range all {
			if o != v && covers(o, v) {
				covered = true
				break
			}
		}
		if !covered {
			keep = append(keep, v)
		}
	}
	return keep
}

func subscriptionsOf(info *natsclient.ConsumerInfo) []string {
	var topics []string
	if raw := info.Metadata["subscriptions"]; raw != "" {
		_ = json.Unmarshal([]byte(raw), &topics)
	}
	return topics
}

var rowLocks sync.Map

// lockRow serializes subscription and pause changes of one row inside this
// owner. One Go process owns these durables, so the former ledger file lock
// is not needed.
func lockRow(row string) func() {
	v, _ := rowLocks.LoadOrStore(row, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (e *Engine) ensureNotice(ctx context.Context, stream, row string) (*natsclient.ConsumerInfo, error) {
	name := noticeConsumer(stream, row)
	info, err := e.JS.Consumer(ctx, stream, name)
	if err == nil {
		return info, nil
	}
	if !errors.Is(err, natsclient.ErrNotFound) {
		return nil, err
	}
	if err := e.JS.Upsert(ctx, natsclient.DurableConfig{Stream: stream, Name: name, Filters: consumerFilters(stream, row, nil), Metadata: map[string]string{"subscriptions": "[]"}}); err != nil {
		return nil, err
	}
	return e.JS.Consumer(ctx, stream, name)
}

// Subscribe adds or removes the row's topic subscription.
func (e *Engine) Subscribe(ctx context.Context, row, topic string, add bool) (map[string]any, error) {
	if !e.Dir.MessagesGranted(row) {
		return nil, e.noGrant("caller", row)
	}
	if !validTopic(topic) {
		return nil, refuse("use a topic, platform or card subject")
	}
	stream := "TOPIC"
	defer lockRow(row)()
	info, err := e.ensureNotice(ctx, stream, row)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, t := range subscriptionsOf(info) {
		set[t] = true
	}
	if add {
		set[topic] = true
	} else {
		delete(set, topic)
	}
	topics := sortedKeys(set)
	raw, _ := json.Marshal(topics)
	meta := map[string]string{}
	for k, v := range info.Metadata {
		meta[k] = v
	}
	meta["subscriptions"] = string(raw)
	if err := e.JS.Upsert(ctx, natsclient.DurableConfig{Stream: stream, Name: info.Name, Filters: consumerFilters(stream, row, topics), Metadata: meta}); err != nil {
		return nil, err
	}
	if topics == nil {
		topics = []string{}
	}
	return map[string]any{"topic": topic, "subscriptions": topics}, nil
}

func (e *Engine) subscribed(ctx context.Context, row, topic string) (bool, error) {
	info, err := e.JS.Consumer(ctx, "TOPIC", noticeConsumer("TOPIC", row))
	if errors.Is(err, natsclient.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, p := range subscriptionsOf(info) {
		if topicMatches(p, topic) {
			return true, nil
		}
	}
	return false, nil
}

// Pause pauses delivery to the row until a future RFC 3339 time; a zero time
// resumes it. Resume is idempotent even for a never-created durable.
func (e *Engine) Pause(ctx context.Context, row string, until time.Time) (map[string]any, error) {
	if !e.Dir.MessagesGranted(row) {
		return nil, e.noGrant("caller", row)
	}
	if !until.IsZero() && !until.After(e.now()) {
		return nil, refuse("until must be a future RFC 3339 time with a timezone")
	}
	type target struct{ stream, name string }
	targets := []target{{StreamInbox, mailboxConsumer(row)}, {"TOPIC", noticeConsumer("TOPIC", row)}}
	defer lockRow(row)()
	markStarted(ctx)
	if !until.IsZero() {
		if _, err := e.JS.Consumer(ctx, StreamInbox, mailboxConsumer(row)); errors.Is(err, natsclient.ErrNotFound) {
			if err := e.JS.Upsert(ctx, natsclient.DurableConfig{Stream: StreamInbox, Name: mailboxConsumer(row), Filters: []string{"dm." + row + ".>"}}); err != nil {
				return nil, err
			}
		}
		if _, err := e.ensureNotice(ctx, "TOPIC", row); err != nil {
			return nil, err
		}
	}
	for _, t := range targets {
		err := e.JS.Pause(ctx, t.stream, t.name, until)
		if errors.Is(err, natsclient.ErrNotFound) && until.IsZero() {
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	if until.IsZero() {
		return map[string]any{"paused_until": nil}, nil
	}
	return map[string]any{"paused_until": until.UTC().Format(time.RFC3339)}, nil
}

type ackParts struct {
	stream, consumer string
	seq              uint64
}

// parseAck reads a JetStream ack subject: $JS.ACK.<stream>.<consumer>.<delivered>.<sseq>.<cseq>.<ts>.<pending>
// or the domain/account form with two extra tokens before the stream.
func parseAck(reply string) (ackParts, bool) {
	t := strings.Split(reply, ".")
	if len(t) < 9 || t[0] != "$JS" || t[1] != "ACK" {
		return ackParts{}, false
	}
	off := 2
	if len(t) >= 12 {
		off = 4
	}
	if len(t) < off+7 {
		return ackParts{}, false
	}
	seq, err := strconv.ParseUint(t[off+3], 10, 64)
	if err != nil || seq == 0 {
		return ackParts{}, false
	}
	return ackParts{t[off], t[off+1], seq}, true
}

var errNotice = func(msg string) error { return refuse("%s", msg) }

func (e *Engine) noticeVisible(ctx context.Context, row, subj string, payload Msg, header map[string]string) bool {
	if !e.Dir.MessagesGranted(row) {
		return false
	}
	switch {
	case strings.HasPrefix(subj, "card."):
		return header["owner"] == row
	}
	return true
}

func decodeNotice(subj string, data []byte, header map[string]string, seq uint64, ts time.Time) (map[string]any, Msg, error) {
	m, err := unpack(data, header)
	if err != nil {
		return nil, nil, err
	}
	id, _ := m.i64("id")
	item := project(id, m, isoformat(ts))
	item["topic"], item["cursor"], item["created_at"] = subj, seq, isoformat(ts)
	return item, m, nil
}

// Notices confirms the supplied ack tokens, then returns unconfirmed topic
// notices. Unconfirmed notices are redelivered on the next read.
func (e *Engine) Notices(ctx context.Context, row string, limit int, tokens []string) ([]map[string]any, error) {
	var replies []string
	for _, tok := range tokens {
		raw, err := base64.URLEncoding.DecodeString(tok)
		if err != nil {
			return nil, errNotice("invalid notice acknowledgement")
		}
		reply := string(raw)
		parts, ok := parseAck(reply)
		if !ok {
			return nil, errNotice("invalid notice acknowledgement")
		}
		if parts.stream != "TOPIC" || parts.consumer != noticeConsumer(parts.stream, row) ||
			!e.Dir.MessagesGranted(row) {
			return nil, errNotice("notice acknowledgement is not permitted for this row")
		}
		saved, err := e.JS.Get(ctx, parts.stream, parts.seq)
		if errors.Is(err, natsclient.ErrNotFound) {
			replies = append(replies, reply) // expired or removed; confirming a gone notice is harmless
			continue
		}
		if err != nil {
			return nil, errNotice("notice acknowledgement cannot be verified")
		}
		_, payload, err := decodeNotice(saved.Subject, saved.Data, saved.Header, saved.Seq, saved.Time)
		if err != nil {
			return nil, errNotice("notice acknowledgement cannot be verified")
		}
		if !e.noticeVisible(ctx, row, saved.Subject, payload, saved.Header) {
			return nil, errNotice("notice acknowledgement is no longer permitted")
		}
		replies = append(replies, reply)
	}
	for _, r := range replies {
		if err := e.JS.Ack(ctx, r, "+ACK"); err != nil {
			return nil, err
		}
	}
	var result []map[string]any
	for _, stream := range []string{"TOPIC"} {
		info, err := e.JS.Consumer(ctx, stream, noticeConsumer(stream, row))
		if errors.Is(err, natsclient.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Paused {
			continue
		}
		topics := subscriptionsOf(info)
		pending := int(info.NumPending) + info.NumAckPending
		want := max(1, limit-len(result))
		wait := 150 * time.Millisecond
		if pending > 0 {
			wait = Timeout
		}
		msgs, err := e.JS.Pull(ctx, stream, info.Name, min(want, max(1, pending)), wait)
		if err != nil {
			if pending > 0 {
				return nil, natsclient.ErrUnavailable
			}
			continue
		}
		var redeliver []string
		for _, m := range msgs {
			if m.Subject == approvalWakeSubject {
				_ = e.JS.Ack(ctx, m.Reply, "+ACK")
				continue
			}
			item, payload, err := decodeNotice(m.Subject, m.Data, m.Header, m.Seq, m.Time)
			match := false
			if err == nil {
				for _, t := range topics {
					if topicMatches(t, m.Subject) {
						match = true
					}
				}
			}
			if err == nil && match && e.noticeVisible(ctx, row, m.Subject, payload, m.Header) {
				item["ack_id"] = base64.URLEncoding.EncodeToString([]byte(m.Reply))
				result = append(result, item)
				redeliver = append(redeliver, m.Reply)
			} else {
				_ = e.JS.Ack(ctx, m.Reply, "-NAK")
			}
		}
		// Wait until the broker queues redelivery of what the caller must confirm.
		for _, r := range redeliver {
			_ = e.JS.Ack(ctx, r, "-NAK")
		}
		if len(result) >= limit {
			break
		}
	}
	return result, nil
}

// WakeGroups are the subjects a waiting read sleeps on: the row's mailbox
// plus its notice consumers when notices are wanted.
func (e *Engine) wakeGroups(ctx context.Context, row string, notices bool) map[string][]string {
	groups := map[string][]string{StreamInbox: {"dm." + row, "dm." + row + ".>", "outcome." + row, "outcome." + row + ".>", "timeout." + row, "timeout." + row + ".>"}}
	if notices {
		for _, stream := range []string{"TOPIC"} {
			info, err := e.JS.Consumer(ctx, stream, noticeConsumer(stream, row))
			var topics []string
			if err == nil {
				topics = subscriptionsOf(info)
			}
			if len(topics) != 0 {
				groups[stream] = consumerFilters(stream, row, topics)
			}
		}
	}
	return groups
}

// mailbox returns the row's received and sent messages in stream order, one
// copy per sequence, at one snapshot. The received and sent filter sets
// overlap on mail a row sends itself, so each is read by its own scan.
func (e *Engine) mailbox(ctx context.Context, row string, startSeq uint64) ([]mailEntry, error) {
	ceiling, err := e.lastSeq(ctx)
	if err != nil {
		return nil, err
	}
	merged := map[uint64]mailEntry{}
	for _, filters := range [][]string{{"dm." + row + ".>", "outcome." + row + ".>", "timeout." + row}, {"dm.*." + row, "outcome.*." + row}} {
		var visitErr error
		err := e.JS.Scan(ctx, natsclient.ScanOptions{Stream: StreamInbox, Filters: filters, StartSeq: startSeq, Ceiling: ceiling}, func(s *natsclient.Stored) bool {
			m, err := unpack(s.Data, s.Header)
			if err != nil {
				visitErr = err
				return false
			}
			id, ok := m.i64("id")
			if !ok {
				id = int64(s.Seq)
			}
			created := m.str("created_at")
			if created == "" {
				created = isoformat(s.Time)
			}
			merged[s.Seq] = mailEntry{id, m, s.Subject, created}
			return true
		})
		if err != nil {
			return nil, err
		}
		if visitErr != nil {
			return nil, visitErr
		}
	}
	seqs := make([]uint64, 0, len(merged))
	for s := range merged {
		seqs = append(seqs, s)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	out := make([]mailEntry, 0, len(seqs))
	for _, s := range seqs {
		out = append(out, merged[s])
	}
	return out, nil
}

type mailEntry struct {
	id      int64
	m       Msg
	subject string
	created string
}

func parseSince(since any) (cursor int64, start time.Time, err error) {
	switch v := since.(type) {
	case nil:
		return 0, time.Time{}, nil
	case float64:
		cursor = int64(v)
	case int64:
		cursor = v
	case json.Number:
		cursor, _ = v.Int64()
	case string:
		if n, perr := strconv.ParseInt(v, 10, 64); perr == nil {
			cursor = n
			break
		}
		t, perr := parseISO(v)
		if perr != nil || !strings.ContainsAny(v[10:], "Z+-") {
			return 0, time.Time{}, refuse("since timestamp needs a timezone")
		}
		return 0, t, nil
	default:
		return 0, time.Time{}, refuse("since must be a nonnegative stream cursor or an RFC 3339 timestamp")
	}
	if cursor < 0 {
		return 0, time.Time{}, refuse("since must be nonnegative")
	}
	return cursor, time.Time{}, nil
}

// Replay reads a topic after a cursor or time and reports retention gaps.
func (e *Engine) Replay(ctx context.Context, row, topic string, since any) (map[string]any, error) {
	if !e.Dir.MessagesGranted(row) {
		return nil, e.noGrant("caller", row)
	}
	if !validTopic(topic) {
		return nil, refuse("use one topic or thread")
	}
	stream := "TOPIC"
	st, err := e.JS.State(ctx, stream)
	if err != nil {
		return nil, err
	}
	cursor, start, err := parseSince(since)
	if err != nil {
		return nil, err
	}
	opt := natsclient.ScanOptions{Stream: stream, Filters: []string{topic}, Batch: 64}
	var gap bool
	if start.IsZero() {
		opt.StartSeq = uint64(cursor) + 1
		gap = st.First > uint64(cursor)+1
	} else {
		opt.StartTime = start
		gap = st.MaxAge > 0 && e.now().Sub(start) > st.MaxAge
		if st.First > 1 {
			if st.Messages > 0 {
				first, err := e.JS.Get(ctx, stream, st.First)
				if err != nil {
					return nil, err
				}
				gap = gap || start.Before(first.Time)
			} else {
				gap = true
			}
		}
	}
	result := []map[string]any{}
	first := true
	var visitErr error
	err = e.JS.Scan(ctx, opt, func(s *natsclient.Stored) bool {
		if s.Subject == approvalWakeSubject {
			return true
		}
		if first && st.MaxMsgsPerSubject > 0 {
			if start.IsZero() {
				gap = gap || int64(s.Seq) > cursor+1
			} else {
				gap = gap || s.Time.After(start)
			}
		}
		first = false
		item, payload, derr := decodeNotice(s.Subject, s.Data, s.Header, s.Seq, s.Time)
		if derr != nil {
			visitErr = derr
			return false
		}
		cursor = int64(s.Seq)
		if e.noticeVisible(ctx, row, s.Subject, payload, s.Header) {
			result = append(result, item)
		}
		return true
	})
	if err == nil {
		err = visitErr
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"messages": result, "cursor": cursor, "gap": gap}, nil
}

// ReplayThread replays a thread after a cursor or time from this row's view.
func (e *Engine) ReplayThread(ctx context.Context, c Caller, thread int64, since any) (map[string]any, error) {
	row := c.Row
	if !e.Dir.MessagesGranted(row) {
		return nil, e.noGrant("caller", row)
	}
	if thread < 1 {
		return nil, refuse("thread must be a positive message id")
	}
	cursor, start, err := parseSince(since)
	if err != nil {
		return nil, err
	}
	rootStored, err := e.getStored(ctx, thread)
	if err != nil {
		return nil, err
	}
	var parent Msg
	if rootStored != nil {
		if parent, err = unpack(rootStored.Data, rootStored.Header); err != nil {
			return nil, err
		}
	}
	topic := ""
	if parent != nil {
		topic = parent.str("topic")
	}
	items := []map[string]any{}
	gap := false
	topicVisible := false
	if topic != "" && e.noticeVisible(ctx, row, topic, parent, nil) {
		topicVisible = true
		found, err := e.Replay(ctx, row, topic, int64(0))
		if err != nil {
			return nil, err
		}
		items, _ = found["messages"].([]map[string]any)
		gap, _ = found["gap"].(bool)
	}
	startSeq := uint64(0)
	if rootStored != nil {
		startSeq = rootStored.Seq
	}
	mail, err := e.mailbox(ctx, row, startSeq)
	if err != nil {
		return nil, err
	}
	var rows []mailEntry
	for _, x := range mail {
		if t, ok := x.m.i64("thread"); ok && t == thread || x.id == thread {
			rows = append(rows, x)
		}
	}
	sent := map[int64]Msg{}
	for _, x := range rows {
		if x.m.str("from") == row {
			sent[x.id] = x.m
		}
	}
	for _, x := range rows {
		replyTo, _ := x.m.i64("reply_to")
		original := sent[replyTo]
		replied := original != nil && x.m.str("to") == row && x.m.str("to_session") == original.str("from_session") &&
			(x.m.str("from") == original.str("to") || x.m.str("from") == "system")
		if !replied {
			ok, err := e.visibleTo(ctx, x.id, x.m, row, c.Session)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		item := project(x.id, x.m, x.created)
		if x.m.str("kind") == "outcome" {
			item["state"], item["note"] = x.m.str("status"), nilIfMissing(x.m, "note")
		}
		items = append(items, item)
	}
	if parent != nil && parent.str("from") == row {
		present := false
		for _, it := range items {
			if it["message_id"] == thread {
				present = true
			}
		}
		if !present {
			created := parent.str("created_at")
			if created == "" {
				created = isoformat(rootStored.Time)
			}
			items = append(items, project(thread, parent, created))
		}
	}
	if len(items) == 0 && !topicVisible {
		return nil, refuse("thread is not visible to this row")
	}
	var selected []map[string]any
	for _, it := range items {
		id, _ := it["message_id"].(int64)
		th, _ := it["thread"].(int64)
		if th != thread && id != thread || id <= cursor {
			continue
		}
		if !start.IsZero() {
			if t, err := parseISO(it["created_at"].(string)); err != nil || !t.After(start) {
				continue
			}
		}
		selected = append(selected, it)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i]["message_id"].(int64) < selected[j]["message_id"].(int64) })
	out := cursor
	for _, it := range selected {
		if id := it["message_id"].(int64); id > out {
			out = id
		}
	}
	if selected == nil {
		selected = []map[string]any{}
	}
	return map[string]any{"messages": selected, "cursor": out, "gap": gap}, nil
}
