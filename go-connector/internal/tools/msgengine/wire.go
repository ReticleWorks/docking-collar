package msgengine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
)

// JetStream streams used for inbox and scheduled delivery.
const (
	StreamInbox = "INBOX"
	StreamSched = "SCH"
)

// RequestError is a definite refusal: nothing was stored.
type RequestError struct{ Msg string }

func (e *RequestError) Error() string { return e.Msg }

// RequestKeyMismatch is a refusal for a reused request_key with new content.
type RequestKeyMismatch struct{ RequestError }

func (e *RequestKeyMismatch) Unwrap() error { return &e.RequestError }

func refuse(format string, args ...any) error { return &RequestError{fmt.Sprintf(format, args...)} }

// ErrInconsistent marks stored state that violates an engine invariant.
var ErrInconsistent = errors.New("stored record is inconsistent")

// tracker records the first JetStream write of a call. An error before it is
// a lookup or validation failure; after it the stored outcome is uncertain.
type tracker struct{ started atomic.Bool }

type trackerKey struct{}

func withTracker(ctx context.Context) (context.Context, *tracker) {
	if t, ok := ctx.Value(trackerKey{}).(*tracker); ok {
		return ctx, t
	}
	t := &tracker{}
	return context.WithValue(ctx, trackerKey{}, t), t
}

func markStarted(ctx context.Context) {
	if t, ok := ctx.Value(trackerKey{}).(*tracker); ok {
		t.started.Store(true)
	}
}

// Msg is a decoded stored message.
type Msg = omap

func (m Msg) str(k string) string {
	v, _ := m.get(k)
	s, _ := v.(string)
	return s
}

func (m Msg) has(k string) bool {
	v, ok := m.get(k)
	return ok && v != nil
}

func (m Msg) i64(k string) (int64, bool) {
	v, _ := m.get(k)
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		if x == math.Trunc(x) {
			return int64(x), true
		}
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

func (m Msg) f64(k string) (float64, bool) {
	v, _ := m.get(k)
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case float64:
		return x, true
	case pyFloat:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func (m Msg) without(keys ...string) Msg {
	var out Msg
outer:
	for _, e := range m {
		for _, k := range keys {
			if e.K == k {
				continue outer
			}
		}
		out = append(out, e)
	}
	return out
}

func b64(s string) string { return base64.URLEncoding.EncodeToString([]byte(s)) }

func unb64(s string) (string, error) {
	raw, err := base64.URLEncoding.DecodeString(s)
	return string(raw), err
}

func sha256hex(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

func subject(kind, to, sender string) string { return kind + "." + to + "." + sender }

func requestKey(sender, key string) string {
	if key != "" {
		return sha256hex(pack([]any{sender, key}))
	}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func pyStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return pyFloatRepr(x)
	case pyFloat:
		return pyFloatRepr(float64(x))
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case json.Number:
		return string(x)
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	return fmt.Sprint(v)
}

// wireFields maps message fields to their stored headers, in Python's order.
var wireFields = [][2]string{
	{"request_id", "request-id"}, {"reply_to", "re"}, {"hops", "hops"}, {"status", "status"},
	{"created_at", "created-at"}, {"issue", "issue"}, {"project", "project"}, {"rev", "rev"},
	{"deadline", "deadline"}, {"deadline_seconds", "deadline-seconds"}, {"recipient", "recipient"},
	{"request_fingerprint", "request-fingerprint"}, {"cancel_subject", "cancel-subject"},
	{"expires_seconds", "expires-seconds"}, {"session_provenance", "session-provenance"},
	{"operation", "operation"}, {"approval_card_id", "approval-card-id"}, {"lane_selector", "lane-selector"},
	{"execution_receipt_id", "execution-receipt-id"}, {"covered_by", "covered-by"},
}

// wire renders a message as its stored body and headers.
func wire(m Msg, id, thread int64) ([]byte, map[string]string) {
	h := map[string]string{"v": "1", "id": strconv.FormatInt(id, 10), "kind": m.str("kind"), "from": m.str("from"),
		"thread": strconv.FormatInt(thread, 10), "subject-b64": b64(m.str("subject"))}
	if m.str("topic") != "" {
		h["topic"] = m.str("topic")
	} else {
		h["to"] = m.str("to")
	}
	for _, f := range wireFields {
		if v, _ := m.get(f[0]); v != nil {
			h[f[1]] = pyStr(v)
		}
	}
	if n, ok := m.i64("expires_seconds"); ok && n != 0 {
		h["Nats-TTL"] = strconv.FormatInt(n, 10)
	}
	for _, f := range [][2]string{{"from_session", "from-session-b64"}, {"to_session", "to-session-b64"}, {"requested_action", "requested-action-b64"}} {
		if s := m.str(f[0]); s != "" {
			h[f[1]] = b64(s)
		}
	}
	if refs, _ := m.get("refs"); refs != nil && !emptyRefs(refs) {
		h["refs-b64"] = b64(string(pack(refs)))
	}
	body := m.str("body")
	if m.str("kind") == "outcome" {
		body = m.str("note")
	}
	return []byte(body), h
}

func emptyRefs(v any) bool {
	switch x := v.(type) {
	case []any:
		return len(x) == 0
	case []omap:
		return len(x) == 0
	}
	return false
}

func decodeJSON(data []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return d.Decode(into)
}

// unpack decodes a stored record. Records without a kind header are legacy
// JSON bodies.
func unpack(data []byte, header map[string]string) (Msg, error) {
	if _, ok := header["kind"]; !ok {
		var raw map[string]any
		if err := decodeJSON(data, &raw); err != nil {
			return nil, err
		}
		var m Msg
		for k, v := range raw {
			m = append(m, kv{k, v})
		}
		return m, nil
	}
	subj := header["subject"]
	if s, ok := header["subject-b64"]; ok {
		d, err := unb64(s)
		if err != nil {
			return nil, err
		}
		subj = d
	}
	m := Msg{{"kind", header["kind"]}, {"from", nilIfEmpty(header, "from")}, {"to", nilIfEmpty(header, "to")}, {"subject", subj}}
	if v := header["re"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, err
		}
		m = append(m, kv{"reply_to", n})
	} else {
		m = append(m, kv{"reply_to", nil})
	}
	if v := header["hops"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, err
		}
		m = append(m, kv{"hops", n})
	} else {
		m = append(m, kv{"hops", nil})
	}
	if v, ok := header["topic"]; ok {
		m = append(m, kv{"topic", v})
	}
	for _, f := range [][2]string{{"request-id", "request_id"}, {"status", "status"}, {"created-at", "created_at"}, {"issue", "issue"},
		{"project", "project"}, {"rev", "rev"}, {"deadline", "deadline"}, {"recipient", "recipient"},
		{"request-fingerprint", "request_fingerprint"}, {"cancel-subject", "cancel_subject"},
		{"session-provenance", "session_provenance"}, {"operation", "operation"}, {"approval-card-id", "approval_card_id"},
		{"execution-receipt-id", "execution_receipt_id"}, {"lane-selector", "lane_selector"}} {
		if v, ok := header[f[0]]; ok {
			m = append(m, kv{f[1], v})
		}
	}
	for _, f := range [][2]string{{"id", "id"}, {"thread", "thread"}, {"covered-by", "covered_by"}, {"expires-seconds", "expires_seconds"}} {
		if v, ok := header[f[0]]; ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, err
			}
			m = append(m, kv{f[1], n})
		}
	}
	if v, ok := header["deadline-seconds"]; ok {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, err
		}
		m = append(m, kv{"deadline_seconds", f})
	}
	for _, f := range [][2]string{{"from-session-b64", "from_session"}, {"to-session-b64", "to_session"},
		{"recipient-session-b64", "recipient_session"}, {"requested-action-b64", "requested_action"}} {
		if v := header[f[0]]; v != "" {
			d, err := unb64(v)
			if err != nil {
				return nil, err
			}
			m = append(m, kv{f[1], d})
		}
	}
	if v := header["refs-b64"]; v != "" {
		d, err := unb64(v)
		if err != nil {
			return nil, err
		}
		var refs any
		if err := decodeJSON([]byte(d), &refs); err != nil {
			return nil, err
		}
		m = append(m, kv{"refs", refs})
	}
	if header["kind"] == "outcome" {
		m = append(m, kv{"note", string(data)})
	} else {
		m = append(m, kv{"body", string(data)})
	}
	return m, nil
}

func nilIfEmpty(h map[string]string, k string) any {
	if v, ok := h[k]; ok && v != "" {
		return v
	}
	return nil
}

// same compares decoded and requested values the way Python's == does:
// numbers compare by value, everything else by canonical encoding.
func same(a, b any) bool {
	fa, oka := numeric(a)
	fb, okb := numeric(b)
	if oka && okb {
		return fa == fb
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return bytes.Equal(pack(a), pack(b))
}

func numeric(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float64:
		return x, true
	case pyFloat:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func validSeq(n int64) bool { return n > 0 }

func hasPrefixAny(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
