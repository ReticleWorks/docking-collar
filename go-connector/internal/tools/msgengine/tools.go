package msgengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	auth "github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/tools/semaphore"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/upstream"
)

const InboxTool = "agent_message_inbox"

const (
	emptySchema = `{"type":"object","properties":{},"additionalProperties":false}`
)

var schemas = map[string]string{
	"agent_message_send":        `{"type":"object","properties":{"to":{"anyOf":[{"type":"string"},{"type":"array","items":{"type":"string"}}],"default":""},"subject":{"type":"string","default":""},"body":{"type":"string","default":""},"reply_to":{"type":"integer","nullable":true},"request_key":{"type":"string","default":""},"deadline_seconds":{"type":"number","nullable":true},"kind":{"type":"string","default":"request"},"project":{"type":"string","default":""},"topic":{"type":"string","default":""},"expires_seconds":{"type":"number","nullable":true},"operation":{"type":"string","default":""},"requested_action":{"type":"string","default":""}},"additionalProperties":false}`,
	"agent_message_wait":        `{"type":"object","properties":{"timeout_seconds":{"type":"number","default":30},"limit":{"type":"integer","default":10},"notice_ack":{"type":"array","items":{"type":"string"},"nullable":true},"until":{"type":"string","enum":["poll","terminal"],"nullable":true}},"additionalProperties":false}`,
	"agent_message_subscribe":   `{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"],"additionalProperties":false}`,
	"agent_message_unsubscribe": `{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"],"additionalProperties":false}`,
	"agent_message_replay":      `{"type":"object","properties":{"topic":{"type":"string","default":""},"thread":{"type":"integer","nullable":true},"since":{"anyOf":[{"type":"integer"},{"type":"string"}],"default":0}},"additionalProperties":false}`,
	"agent_message_pause":       `{"type":"object","properties":{"until":{"type":"string"}},"required":["until"],"additionalProperties":false}`,
	"agent_message_resume":      emptySchema,
	"agent_message_view":        `{"type":"object","properties":{"scope":{"type":"string","enum":["own","all"],"default":"own"},"message_id":{"type":"integer","nullable":true},"request_key":{"type":"string","default":""}},"additionalProperties":false}`,

	"agent_message_reply": `{"type":"object","properties":{"message_id":{"type":"integer"},"status":{"type":"string","enum":["acknowledged","done","rejected"]},"note":{"type":"string"},"approval_card_id":{"type":"string","nullable":true},"covered_by":{"type":"integer","nullable":true},"execution_receipt_id":{"type":"string","nullable":true}},"required":["message_id","status","note"],"additionalProperties":false}`,
}

const inboxSchema = `{"type":"object","properties":{"status":{"type":"string","enum":["pending","open","acknowledged","done","rejected"],"description":"Omit to read every status."},"offset":{"type":"integer","default":0},"box":{"type":"string","enum":["inbox","sent"],"default":"inbox"},"wait_seconds":{"type":"number","default":0},"limit":{"type":"integer","default":10},"notice_ack":{"type":"array","items":{"type":"string"},"nullable":true},"fields":{"type":"array","items":{"type":"string"},"nullable":true},"max_body_chars":{"type":"integer","nullable":true},"summary":{"type":"boolean","default":false},"message_id":{"type":"integer","nullable":true},"include_notices":{"type":"boolean","nullable":true}},"additionalProperties":false}`

var descriptions = map[string]string{

	"agent_message_send":        "Send a request or notice to mailbox rows or topic.<name>. Pass a stable request_key for safe retries, expires_seconds on notices, Links: lines for stamped file refs, and operation/requested_action when declaring risk.",
	"agent_message_inbox":       "Poll inbox or box=sent (status: pending|acknowledged|open|done|rejected). Pass next_offset until null, pass ack_id values in notice_ack, wait via wait_seconds. Opt-in: summary=true is metadata only; max_body_chars cuts bodies and notes; include_notices=false drops notices; message_id reads one whole.",
	"agent_message_wait":        "Wait for pending requests or subscribed notices; until=\"terminal\" holds until one arrives. Confirm ack_id via notice_ack; page remaining items with agent_message_inbox.",
	"agent_message_subscribe":   "Subscribe your row to a topic. Notices arrive in the notices field of inbox and wait results; confirm their ack_id values with notice_ack on the next read.",
	"agent_message_unsubscribe": "Remove your row's topic subscription without removing the stored messages.",
	"agent_message_replay":      "Replay a topic or thread after a cursor or RFC 3339 time. A gap means earlier messages may have expired or been evicted. Current grants govern visibility.",
	"agent_message_pause":       "Pause delivery to your row until a future RFC 3339 time.",
	"agent_message_resume":      "Resume delivery to your row now.",
	"agent_message_view":        "See unacknowledged requests, overdue and dead-lettered messages, and failed wakes. Use request_key alone for recipient progress.",

	"agent_message_reply": "Reply acknowledged, done, or rejected with a nonempty note (senders may withdraw with done/rejected). Use covered_by to resolve a sibling request without repeating work.",
}

// Failure maps an engine error to the dispatcher's result. A refusal is
// definite; an unreachable store before any write is not-dispatched; a
// failure after the first write is an unknown outcome the caller must
// reconcile with the same request_key, never replay blindly.
func Failure(err error, started bool, unknown string) *upstream.Failure {
	var re *RequestError
	var stage *StageError
	switch {
	case errors.As(err, &re):
		return &upstream.Failure{Message: re.Msg}
	case errors.As(err, &stage):
		return &upstream.Failure{Message: stage.Error(), Dispatched: started}
	case started:
		return &upstream.Failure{Message: unknown, Dispatched: true}
	case errors.Is(err, natsclient.ErrUnavailable):
		return &upstream.Failure{Message: "JetStream is unavailable; nothing was stored"}
	}
	return &upstream.Failure{Message: fmt.Sprintf("message operation failed before dispatch; nothing was stored (%s)", errKind(err))}
}

// Register installs tools for authenticated mailbox rows. A call without the messages grant is
// refused by the dispatcher before the handler runs.
func Register(add func(semaphore.Tool), policy semaphore.Policy, e *Engine) {
	grant := func(a semaphore.Access) bool { return a.Messages }
	def := func(name string, schema string, h func(ctx context.Context, c Caller, raw json.RawMessage) (any, error), unknown string) {
		tool := semaphore.Define(name, descriptions[name], schema, false, policy, grant,
			func(ctx context.Context, p auth.Principal, _ semaphore.Access, raw json.RawMessage) (any, *upstream.Failure) {
				ctx, tr := withTracker(ctx)
				c := Caller{Row: p.Identity}
				if c.Row == "" {
					return nil, semaphore.Refuse("The caller has no mailbox row.")
				}
				out, err := h(ctx, c, raw)
				if err != nil {
					return nil, Failure(err, tr.started.Load(), unknown)
				}
				return out, nil
			})
		tool.MarkerKey = "_message_data"
		add(tool)
	}
	decode := func(raw json.RawMessage, name string, into any) error {
		if semaphore.Decode(raw, schemas[name], into) != nil {
			return refuse("invalid arguments for %s", name)
		}
		return nil
	}
	def("agent_message_send", schemas["agent_message_send"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		var a struct {
			To              json.RawMessage `json:"to"`
			Subject, Body   string
			ReplyTo         *int64   `json:"reply_to"`
			RequestKey      string   `json:"request_key"`
			DeadlineSeconds *float64 `json:"deadline_seconds"`
			Kind            string
			Project         string
			Topic           string
			ExpiresSeconds  *float64 `json:"expires_seconds"`
			Operation       string
			RequestedAction string `json:"requested_action"`
		}
		a.Kind = "request"
		if err := decode(raw, "agent_message_send", &a); err != nil {
			return nil, err
		}
		args := SendArgs{Topic: a.Topic, Subject: a.Subject, Body: a.Body, ReplyTo: a.ReplyTo, RequestKey: a.RequestKey,
			DeadlineSeconds: a.DeadlineSeconds, Kind: a.Kind, Project: a.Project, ExpiresSeconds: a.ExpiresSeconds,
			Operation: a.Operation, RequestedAction: a.RequestedAction}
		if len(a.To) != 0 && string(a.To) != "null" {
			var one string
			var many []string
			switch {
			case json.Unmarshal(a.To, &one) == nil:
				if one != "" {
					args.To = []string{one}
				}
			case json.Unmarshal(a.To, &many) == nil:
				args.To, args.ToIsList = many, true
			default:
				return nil, refuse("at least one recipient is required")
			}
		}
		if args.ToIsList && len(args.To) == 0 {
			return nil, refuse("at least one recipient is required")
		}
		return e.Send(ctx, c, args)
	}, "JetStream storage outcome is unknown; retry with the same request_key")

	// agent_message_inbox: projection of the engine's page.
	inbox := semaphore.Define("agent_message_inbox", descriptions["agent_message_inbox"], inboxSchema, false, policy, grant,
		func(ctx context.Context, p auth.Principal, _ semaphore.Access, raw json.RawMessage) (any, *upstream.Failure) {
			c := Caller{Row: p.Identity}
			a := struct {
				Status         string
				Offset         int64
				Box            string
				WaitSeconds    float64 `json:"wait_seconds"`
				Limit          int
				NoticeAck      []string `json:"notice_ack"`
				Fields         []string
				MaxBodyChars   *int `json:"max_body_chars"`
				Summary        bool
				MessageID      *int64 `json:"message_id"`
				IncludeNotices *bool  `json:"include_notices"`
			}{Box: "inbox", Limit: PageLimit}
			if semaphore.Decode(raw, inboxSchema, &a) != nil {
				return nil, semaphore.Refuse("Invalid inbox arguments.")
			}
			if a.MaxBodyChars != nil && *a.MaxBodyChars < 0 {
				return nil, semaphore.Refuse("max_body_chars must be a whole number of at least 0 (0 keeps whole text)")
			}
			var result map[string]any
			if a.MessageID == nil {
				wanted := a.Box == "inbox" && (a.Offset == 0 && a.IncludeNotices == nil || a.IncludeNotices != nil && *a.IncludeNotices)
				var err error
				ctx, tr := withTracker(ctx)
				_ = tr
				result, err = e.Poll(ctx, c, PollArgs{State: a.Status, Offset: a.Offset, Box: a.Box, Wait: time.Duration(a.WaitSeconds * float64(time.Second)),
					Limit: a.Limit, IncludeNotices: wanted || len(a.NoticeAck) != 0, NoticeAck: a.NoticeAck})
				if err != nil {
					return nil, Failure(err, false, "")
				}
				if a.IncludeNotices != nil && !*a.IncludeNotices {
					delete(result, "notices")
				}
			} else {
				if a.Status != "" || a.Offset != 0 || a.WaitSeconds != 0 || len(a.NoticeAck) != 0 || a.Limit != PageLimit || *a.MessageID < 1 {
					return nil, semaphore.Refuse("message_id is a whole number and is read alone: pass only box, fields, max_body_chars, summary (status, offset, wait_seconds, notice_ack and a limit other than the default are refused; their default values are tolerated)")
				}
				if !e.Dir.MessagesGranted(c.Row) {
					return nil, Failure(e.noGrant("caller", c.Row), false, "")
				}
				item, err := e.ReadMessage(ctx, c.Row, *a.MessageID, a.Box, c.Session)
				if err != nil {
					return nil, Failure(err, false, "")
				}
				msgs := []map[string]any{}
				if item != nil {
					msgs = append(msgs, item)
				}
				result = map[string]any{"messages": msgs, "next_offset": nil}
			}
			return projectInbox(result, a.Fields, a.Summary, a.MaxBodyChars), nil
		})
	inbox.MarkerKey = "_message_data"
	add(inbox)

	def("agent_message_wait", schemas["agent_message_wait"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		a := struct {
			TimeoutSeconds float64 `json:"timeout_seconds"`
			Limit          int
			NoticeAck      []string `json:"notice_ack"`
			Until          *string
		}{TimeoutSeconds: 30, Limit: PageLimit}
		if err := decode(raw, "agent_message_wait", &a); err != nil {
			return nil, err
		}
		if a.TimeoutSeconds < 0 {
			return nil, refuse("wait seconds must be at least 0")
		}
		wait := time.Duration(a.TimeoutSeconds * float64(time.Second))
		if a.Until != nil && *a.Until == "terminal" {
			wait = RequestCeiling - PostReadBudget - time.Second
		}
		return e.Poll(ctx, c, PollArgs{State: "pending", Box: "inbox", Wait: wait, Limit: a.Limit, IncludeNotices: true, NoticeAck: a.NoticeAck})
	}, "")

	subscribe := func(name string, add bool) {
		def(name, schemas[name], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
			var a struct{ Topic string }
			if err := decode(raw, name, &a); err != nil {
				return nil, err
			}
			return e.Subscribe(ctx, c.Row, a.Topic, add)
		}, "subscription outcome is unknown; retry the same change")
	}
	subscribe("agent_message_subscribe", true)
	subscribe("agent_message_unsubscribe", false)

	def("agent_message_replay", schemas["agent_message_replay"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		var a struct {
			Topic  string
			Thread *int64
			Since  json.RawMessage
		}
		if err := decode(raw, "agent_message_replay", &a); err != nil {
			return nil, err
		}
		if (a.Topic != "") == (a.Thread != nil) || a.Topic != "" && !validTopic(a.Topic) {
			return nil, refuse("use one topic or thread")
		}
		var since any = int64(0)
		if len(a.Since) != 0 {
			var s string
			var n json.Number
			if json.Unmarshal(a.Since, &s) == nil {
				since = s
			} else if json.Unmarshal(a.Since, &n) == nil {
				since = n
			} else {
				return nil, refuse("since must be a nonnegative stream cursor or an RFC 3339 timestamp")
			}
		}
		var out map[string]any
		var err error
		if a.Thread != nil {
			out, err = e.ReplayThread(ctx, c, *a.Thread, since)
		} else {
			out, err = e.Replay(ctx, c.Row, a.Topic, since)
		}
		if err != nil {
			var re *RequestError
			if errors.As(err, &re) {
				return nil, err
			}
			return nil, refuse("JetStream replay failed (cause: %s); retry the read", errKind(err))
		}
		if !e.Dir.MessagesGranted(c.Row) {
			return nil, e.noGrant("caller", c.Row)
		}
		return out, nil
	}, "")

	def("agent_message_pause", schemas["agent_message_pause"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		var a struct{ Until string }
		if err := decode(raw, "agent_message_pause", &a); err != nil {
			return nil, err
		}
		t, err := parseISO(a.Until)
		if err != nil || !strings.ContainsAny(a.Until[min(len(a.Until), 10):], "Z+-") {
			return nil, refuse("until must be a future RFC 3339 time with a timezone")
		}
		return e.Pause(ctx, c.Row, t)
	}, "pause outcome is unknown; retry the same change")
	def("agent_message_resume", schemas["agent_message_resume"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		if semaphore.Decode(raw, emptySchema, &struct{}{}) != nil {
			return nil, refuse("This tool takes no arguments.")
		}
		return e.Pause(ctx, c.Row, time.Time{})
	}, "pause outcome is unknown; retry the same change")

	def("agent_message_view", schemas["agent_message_view"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		a := struct {
			Scope      string
			MessageID  *int64 `json:"message_id"`
			RequestKey string `json:"request_key"`
		}{Scope: "own"}
		if err := decode(raw, "agent_message_view", &a); err != nil {
			return nil, err
		}
		if !e.Dir.MessagesGranted(c.Row) {
			return nil, e.noGrant("caller", c.Row)
		}
		if a.RequestKey != "" {
			if a.Scope != "own" || a.MessageID != nil {
				return nil, refuse("use request_key alone to read the status of your keyed send")
			}
			out, err := e.SentRequest(ctx, c.Row, a.RequestKey)
			if err != nil {
				return nil, refuse("JetStream delivery view failed (cause: %s); retry the read", errKind(err))
			}
			return out, nil
		}
		out, err := e.View(ctx, c, a.Scope, a.MessageID)
		if err != nil {
			var re *RequestError
			if errors.As(err, &re) {
				return nil, err
			}
			return nil, refuse("JetStream delivery view failed (cause: %s); retry the read", errKind(err))
		}
		return out, nil
	}, "")

	def("agent_message_reply", schemas["agent_message_reply"], func(ctx context.Context, c Caller, raw json.RawMessage) (any, error) {
		var a ReplyArgs
		var in struct {
			MessageID          int64 `json:"message_id"`
			Status, Note       string
			ApprovalCardID     *string `json:"approval_card_id"`
			CoveredBy          *int64  `json:"covered_by"`
			ExecutionReceiptID *string `json:"execution_receipt_id"`
		}
		if err := decode(raw, "agent_message_reply", &in); err != nil {
			return nil, err
		}
		if !e.Dir.ReplyGranted(c.Row) {
			return nil, e.noGrant("caller", c.Row)
		}
		a = ReplyArgs{in.MessageID, in.Status, in.Note, in.ApprovalCardID, in.CoveredBy, in.ExecutionReceiptID}
		out, err := e.Reply(ctx, c, a, e.Dir.MessagesGranted(c.Row))
		if err != nil {
			var re *RequestError
			if errors.As(err, &re) {
				return nil, err
			}
			if tr, ok := ctx.Value(trackerKey{}).(*tracker); ok && !tr.started.Load() {
				return nil, refuse("JetStream reply could not reach commit; reply was not stored")
			}
			return nil, err
		}
		return out, nil
	}, "JetStream reply outcome is unknown; read the request before retrying")
}

var summaryFields = []string{"message_id", "sender", "sender_session", "to", "subject", "kind", "state", "created_at", "expires_at", "deadline",
	"thread", "reply_to", "topic", "issue", "project", "hops", "operation", "risk_class", "approval", "approval_card_id",
	"execution_receipt_id", "covered_by", "outcome_id", "claimed_by", "claimable", "claim_owner_status",
	"original_to", "fallback_reason", "fallback_at", "body_chars"}

// projectInbox applies the opt-in digest controls. A call that passes none of
// them returns whole bodies and notes; a named fields list wins over summary.
func projectInbox(result map[string]any, fields []string, summary bool, maxBody *int) map[string]any {
	msgs, _ := result["messages"].([]map[string]any)
	useSummary := summary && len(fields) == 0
	keep := fields
	if useSummary {
		keep = summaryFields
	}
	out := make([]map[string]any, 0, len(msgs))
	for _, item := range msgs {
		size := 0
		if body, ok := item["body"].(string); ok {
			size = utf8.RuneCountInString(body)
		}
		rec := map[string]any{}
		for k, v := range item {
			if len(keep) == 0 || contains(keep, k) {
				rec[k] = v
			}
		}
		if useSummary {
			rec["body_chars"] = size
			for k, v := range rec {
				if v == nil {
					delete(rec, k)
				}
			}
		}
		if maxBody != nil && *maxBody > 0 {
			for _, key := range []string{"body", "note"} {
				text, ok := rec[key].(string)
				if ok && utf8.RuneCountInString(text) > *maxBody {
					runes := []rune(text)
					rec[key], rec[key+"_chars"], rec[key+"_truncated"] = string(runes[:*maxBody]), len(runes), true
					if _, has := rec["message_id"]; !has {
						rec["message_id"] = item["message_id"]
					}
				}
			}
		}
		out = append(out, rec)
	}
	result["messages"] = out
	if useSummary {
		result["summary"] = true
	}
	return result
}
