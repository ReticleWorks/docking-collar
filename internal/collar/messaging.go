package collar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/mailbox"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
)

const inboxTool = "agent_message_inbox"

// directory answers mailbox questions from the live policy.
type directory struct{ policy *authority.Store }

func (d directory) Resolve(name string) string {
	policy, err := d.policy.Current()
	if err != nil {
		return ""
	}
	if agent, ok := policy.Aliases[name]; ok {
		name = agent
	}
	p, err := policy.ActivePrincipal(name, "")
	if err != nil || !p.Row.Messages || !policy.AllowsOperation(p, inboxTool) {
		return ""
	}
	return name
}

func (d directory) Admin(agent string) bool {
	policy, err := d.policy.Current()
	if err != nil {
		return false
	}
	p, err := policy.ActivePrincipal(agent, "")
	return err == nil && p.Row.Messages && p.Row.MessagesAdmin
}

func (a *application) registerMessaging(ctx context.Context) error {
	settings := a.config.Messaging
	if settings.URL == "" {
		a.server.CallerFacts = func() map[string]any { return map[string]any{"messaging": "unconfigured"} }
		return nil
	}
	u, err := url.Parse(settings.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("messaging.nats_url must be tls://HOST:PORT or nats://127.0.0.1:PORT; put the login in user and password_ref")
	}
	if u.Scheme != "tls" && !(u.Scheme == "nats" && authority.IsLoopback(u.Hostname())) {
		return errors.New("messaging.nats_url must use tls:// unless the server is on this computer")
	}
	password := ""
	if settings.PasswordRef != "" {
		if password, err = a.credential(ctx, settings.PasswordRef); err != nil {
			return fmt.Errorf("messaging.password_ref: %w", err)
		}
	}
	store, err := mailbox.Connect(mailbox.Config{URL: settings.URL, User: settings.User, Password: password})
	if err != nil {
		return fmt.Errorf("messaging: %w", err)
	}
	a.cleanup = append(a.cleanup, store.Close)
	a.server.CallerFacts = func() map[string]any {
		if store.Connected() {
			return map[string]any{"messaging": "connected"}
		}
		return map[string]any{"messaging": "unreachable"}
	}
	if settings.Provision {
		if err := store.Provision(ctx); err != nil {
			return fmt.Errorf("messaging.provision: cannot create the stream %s on %s: %w", mailbox.Stream, settings.URL, err)
		}
	}
	box := mailbox.New(store, directory{a.policy})
	for _, tool := range messageTools(box) {
		if err := a.server.Register(mcp.NativeTool{
			Name: tool.name, Family: mcp.Messages, Description: tool.description, InputSchema: tool.schema,
			Annotations: tool.annotations(),
			Allow:       func(p authority.Principal) bool { return p.Row.Messages },
			Denied: func(_ context.Context, call mcp.NativeCall) string {
				return fmt.Sprintf("Agent %q may not use messages. The policy would need messages: true.", call.Principal.Identity)
			},
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult { return a.runMessage(ctx, tool, call) },
		}); err != nil {
			return err
		}
	}
	return nil
}

type messageTool struct {
	name, description string
	schema            json.RawMessage
	// unknown tells the caller what to do when a write has no clear outcome. A
	// read has none.
	unknown string
	run     func(ctx context.Context, agent string, args json.RawMessage) (any, error)
}

func (t messageTool) annotations() mcp.Annotations {
	switch t.name {
	case "agent_message_view", "agent_message_replay":
		return mcp.Annotations{ReadOnly: true, Idempotent: true}
	case "agent_message_subscribe":
		return mcp.Annotations{Idempotent: true}
	case "agent_message_send":
		// A stop withdraws an earlier request. A request_key is optional.
		return mcp.Annotations{Destructive: true}
	default:
		// Even inbox and wait can advance the notice acknowledgement.
		return mcp.Annotations{Destructive: true, Idempotent: true}
	}
}

var errArguments = errors.New("invalid arguments")

func (a *application) runMessage(ctx context.Context, tool messageTool, call mcp.NativeCall) mcp.NativeResult {
	value, err := tool.run(ctx, call.Principal.Identity, call.Arguments)
	var reason mailbox.Refusal
	switch {
	case err == nil:
	case errors.Is(err, errArguments):
		return refused(call.ActionID, "Invalid arguments: "+strings.TrimPrefix(err.Error(), "invalid arguments: ")+". Check the tool input schema.")
	case errors.As(err, &reason):
		return refused(call.ActionID, string(reason))
	case errors.Is(err, mailbox.ErrUnknown):
		return problem(call.ActionID, "OUTCOME_UNKNOWN", envelope.Unknown, false, "The message store did not confirm the write. "+tool.unknown)
	case errors.Is(err, mailbox.ErrUnavailable):
		return problem(call.ActionID, "CALL_RETRY", envelope.NotDispatched, true, strings.ToUpper(err.Error()[:1])+err.Error()[1:]+". Nothing was stored.")
	default:
		return problem(call.ActionID, "CALL_FAILED", envelope.NotDispatched, true, "The message operation did not finish. Nothing was stored.")
	}
	if _, err := call.Reauthenticate(); err != nil {
		if tool.unknown != "" {
			return problem(call.ActionID, "OUTCOME_UNKNOWN", envelope.Unknown, false, "The grant changed after the write was stored.")
		}
		return refused(call.ActionID, "The grant changed during the call.")
	}
	clean, err := a.redact.Clean(value)
	if err != nil {
		return problem(call.ActionID, "CALL_FAILED", envelope.Unknown, false, "The result was withheld because it could not be checked for credentials.")
	}
	return mcp.NativeResult{Value: clean, External: true}
}

func messageSchema(properties map[string]property, required ...string) json.RawMessage {
	schema := objectSchema(properties, slices.DeleteFunc(slices.Collect(maps.Keys(properties)), func(name string) bool {
		return slices.Contains(required, name)
	})...)
	raw, _ := json.Marshal(schema)
	return raw
}

func parse(raw json.RawMessage, into any) error {
	if err := decodeArguments(raw, into); err != nil {
		return fmt.Errorf("%w: %w", errArguments, err)
	}
	return nil
}

func choice(description string, values ...string) property {
	return property{"type": "string", "enum": values, "description": description}
}

func toggle(description string) property {
	return property{"type": "boolean", "description": description}
}

func seconds(value float64) time.Duration {
	return time.Duration(min(max(value, -1), 3600) * float64(time.Second))
}

func messageTools(box *mailbox.Mailbox) []messageTool {
	ackIDs := property{"type": "array", "items": text("An ack_id."), "description": "ack_id values of topic notices you handled. One confirms every earlier notice too."}
	wait := property{"type": "number", "minimum": 0, "description": "Seconds to wait for a first message, at most 45."}
	limit := property{"type": "integer", "minimum": 1, "maximum": 100, "default": 10, "description": "Messages for each page."}
	topic := text("topic.NAME. Use * for one part of the name and a final > for the rest.")
	subscribe := func(name, description string, add bool) messageTool {
		return messageTool{name: name, description: description, schema: messageSchema(map[string]property{"topic": topic}, "topic"),
			unknown: "Repeat the same call.",
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				var a struct {
					Topic string `json:"topic"`
				}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				return box.Subscribe(ctx, agent, a.Topic, add)
			}}
	}
	return []messageTool{
		{
			name: "agent_message_send",
			description: "Send a message to agents or to a topic. A request or a question stays open until its recipient replies done or rejected. " +
				"Pass a request_key, and repeat it to retry safely.",
			schema: messageSchema(map[string]property{
				"to":               {"anyOf": []property{{"type": "string"}, {"type": "array", "items": property{"type": "string"}, "maxItems": 100}}, "description": "Agent name, or a list of names."},
				"topic":            text("topic.NAME, instead of to."),
				"kind":             choice("request is the default. stop withdraws the request in reply_to.", "request", "question", "notice", "answer", "stop"),
				"subject":          text("One line."),
				"body":             text("The message."),
				"reply_to":         number("message_id this message answers.", 1),
				"request_key":      text("Your own identifier for this message."),
				"deadline_seconds": {"type": "number", "minimum": 0, "description": "Seconds until an open request counts as overdue. The default is one day."},
				"expires_seconds":  {"type": "number", "minimum": 1, "description": "Seconds until a notice is deleted."},
				"project":          text("A label."),
				"operation":        choice("What kind of action the request asks for. The label informs the recipient and grants nothing.", mailbox.Operations...),
				"requested_action": text("The exact action, together with operation."),
			}, "subject", "body"),
			unknown: "Send it again with the same request_key; without one, look in the sent box first.",
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				var a struct {
					To              json.RawMessage `json:"to"`
					Topic           string          `json:"topic"`
					Kind            string          `json:"kind"`
					Subject         string          `json:"subject"`
					Body            string          `json:"body"`
					ReplyTo         int64           `json:"reply_to"`
					RequestKey      string          `json:"request_key"`
					DeadlineSeconds *float64        `json:"deadline_seconds"`
					ExpiresSeconds  float64         `json:"expires_seconds"`
					Project         string          `json:"project"`
					Operation       string          `json:"operation"`
					RequestedAction string          `json:"requested_action"`
				}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				var one string
				var to []string
				if len(a.To) != 0 && json.Unmarshal(a.To, &to) != nil {
					if json.Unmarshal(a.To, &one) != nil {
						return nil, fmt.Errorf("%w: to must be a name or a list of names", errArguments)
					}
					if one != "" {
						to = []string{one}
					}
				}
				items, err := box.Send(ctx, agent, mailbox.SendArgs{To: to, Topic: a.Topic, Kind: a.Kind, Subject: a.Subject, Body: a.Body,
					ReplyTo: a.ReplyTo, RequestKey: a.RequestKey, DeadlineSeconds: a.DeadlineSeconds, ExpiresSeconds: a.ExpiresSeconds,
					Project: a.Project, Operation: a.Operation, RequestedAction: a.RequestedAction})
				if err != nil {
					return nil, err
				}
				if len(items) == 1 {
					return items[0], nil
				}
				return map[string]any{"messages": items, "duplicate": items[0].Duplicate}, nil
			},
		},
		{
			name:        "agent_message_reply",
			description: "Set the status of a request you received: acknowledged, done or rejected, with a note. A sender can withdraw a request with done or rejected.",
			schema: messageSchema(map[string]property{
				"message_id": number("message_id of the request.", 1),
				"status":     choice("done and rejected are final.", "acknowledged", "done", "rejected"),
				"note":       text("What you did, or why not."),
			}, "message_id", "status", "note"),
			unknown: "Repeat the same reply; a stored one is not stored twice.",
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				var a struct {
					ID     int64  `json:"message_id"`
					Status string `json:"status"`
					Note   string `json:"note"`
				}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				return box.Reply(ctx, agent, a.ID, a.Status, a.Note)
			},
		},
		{
			name:        inboxTool,
			description: "Read your messages, newest first, or the ones you sent. Pass next_offset as offset for the next page.",
			schema: messageSchema(map[string]property{
				"box":             choice("inbox is the default.", "inbox", "sent"),
				"status":          choice("Only requests in this state. open means pending or acknowledged.", "pending", "open", "acknowledged", "done", "rejected"),
				"offset":          number("next_offset of the previous page.", 0),
				"limit":           limit,
				"wait_seconds":    wait,
				"notice_ack":      ackIDs,
				"include_notices": toggle("Include notices of your topics. The default is true on the first page of the inbox."),
				"message_id":      number("Read only this message.", 1),
				"fields":          {"type": "array", "items": property{"type": "string"}, "description": "Return only these fields."},
				"summary":         toggle("Leave out bodies and notes."),
				"max_body_chars":  number("Cut longer bodies and notes to this length.", 1),
			}),
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				return readInbox(ctx, box, agent, raw)
			},
		},
		{
			name: "agent_message_wait",
			description: "Wait for work: returns new messages, oldest first, then your older pending requests, and topic notices, as soon as there are any. " +
				"Pass the returned cursor as after, so nothing that arrives between two calls is missed.",
			schema: messageSchema(map[string]property{
				"timeout_seconds": {"type": "number", "minimum": 0, "default": 30, "description": "Seconds to wait, at most 45."},
				"until":           choice("terminal waits the full 45 seconds when nothing arrives.", "poll", "terminal"),
				"after":           number("cursor of the previous wait. The default is now.", 0),
				"limit":           limit,
				"notice_ack":      ackIDs,
			}),
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				a := struct {
					Timeout float64  `json:"timeout_seconds"`
					Until   string   `json:"until"`
					After   int64    `json:"after"`
					Limit   int      `json:"limit"`
					Ack     []string `json:"notice_ack"`
				}{Timeout: 30, Limit: 10}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				q := mailbox.Query{Status: "pending", Limit: a.Limit, Wait: seconds(a.Timeout), Notices: true, Confirm: a.Ack, NewSince: a.After, ForWait: true}
				switch a.Until {
				case "", "poll":
				case "terminal":
					q.Wait = mailbox.MaxWait
				default:
					return nil, fmt.Errorf("%w: until must be poll or terminal", errArguments)
				}
				return box.Read(ctx, agent, q)
			},
		},
		{
			name:        "agent_message_view",
			description: "List open requests: unacknowledged, acknowledged and overdue. With request_key, show the progress of what you sent under it.",
			schema: messageSchema(map[string]property{
				"scope":       choice("own is the default. all needs messages_admin.", "own", "all"),
				"message_id":  number("Only this request.", 1),
				"request_key": text("A request_key you used."),
			}),
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				var a struct {
					Scope string `json:"scope"`
					ID    int64  `json:"message_id"`
					Key   string `json:"request_key"`
				}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				if a.Scope != "" && a.Scope != "own" && a.Scope != "all" {
					return nil, fmt.Errorf("%w: scope must be own or all", errArguments)
				}
				if a.Key != "" {
					return box.Sent(ctx, agent, a.Key)
				}
				return box.View(ctx, agent, a.Scope == "all", a.ID)
			},
		},
		{
			name:        "agent_message_replay",
			description: "Read a topic or a thread again, oldest first. gap means that older messages were already deleted.",
			schema: messageSchema(map[string]property{
				"topic":  topic,
				"thread": number("thread or message_id, instead of topic.", 1),
				"since":  {"anyOf": []property{{"type": "integer", "minimum": 0}, {"type": "string"}}, "description": "A cursor from an earlier replay, or an RFC 3339 time."},
			}),
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				var a struct {
					Topic  string          `json:"topic"`
					Thread int64           `json:"thread"`
					Since  json.RawMessage `json:"since"`
				}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				value := strings.Trim(string(a.Since), "\"")
				if value == "" || value == "null" {
					return box.Replay(ctx, agent, a.Topic, a.Thread, 0, time.Time{})
				}
				if cursor, err := strconv.ParseInt(value, 10, 64); err == nil {
					return box.Replay(ctx, agent, a.Topic, a.Thread, cursor, time.Time{})
				}
				since, err := time.Parse(time.RFC3339, value)
				if err != nil {
					return nil, fmt.Errorf("%w: since must be a cursor or an RFC 3339 time", errArguments)
				}
				return box.Replay(ctx, agent, a.Topic, a.Thread, 0, since)
			},
		},
		subscribe("agent_message_subscribe", "Subscribe to a topic. Its notices arrive with your inbox and wait results until you pass their ack_id in notice_ack.", true),
		subscribe("agent_message_unsubscribe", "Remove a topic subscription. The messages stay stored.", false),
		{
			name:        "agent_message_pause",
			description: "Hold back your topic notices until a time. Requests still arrive.",
			schema:      messageSchema(map[string]property{"until": text("An RFC 3339 time.")}, "until"),
			unknown:     "Repeat the same call.",
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				var a struct {
					Until time.Time `json:"until"`
				}
				if err := parse(raw, &a); err != nil {
					return nil, err
				}
				if a.Until.IsZero() {
					return nil, fmt.Errorf("%w: until is required", errArguments)
				}
				return box.Pause(ctx, agent, a.Until)
			},
		},
		{
			name:        "agent_message_resume",
			description: "Deliver your topic notices again.",
			schema:      messageSchema(map[string]property{}),
			unknown:     "Repeat the same call.",
			run: func(ctx context.Context, agent string, raw json.RawMessage) (any, error) {
				if err := parse(raw, &struct{}{}); err != nil {
					return nil, err
				}
				return box.Pause(ctx, agent, time.Time{})
			},
		},
	}
}

func readInbox(ctx context.Context, box *mailbox.Mailbox, agent string, raw json.RawMessage) (any, error) {
	a := struct {
		Box      string   `json:"box"`
		Status   string   `json:"status"`
		Offset   int64    `json:"offset"`
		Limit    int      `json:"limit"`
		Wait     float64  `json:"wait_seconds"`
		Ack      []string `json:"notice_ack"`
		Notices  *bool    `json:"include_notices"`
		ID       int64    `json:"message_id"`
		Fields   []string `json:"fields"`
		Summary  bool     `json:"summary"`
		MaxChars int      `json:"max_body_chars"`
	}{Box: "inbox", Limit: 10}
	if err := parse(raw, &a); err != nil {
		return nil, err
	}
	if a.Box != "inbox" && a.Box != "sent" || !slices.Contains([]string{"", "pending", "open", "acknowledged", "done", "rejected"}, a.Status) {
		return nil, fmt.Errorf("%w: box or status has an unknown value", errArguments)
	}
	if a.MaxChars < 0 {
		return nil, fmt.Errorf("%w: max_body_chars must be positive", errArguments)
	}
	page := &mailbox.Page{}
	var err error
	if a.ID != 0 {
		var item *mailbox.Item
		if item, err = box.Get(ctx, agent, a.ID); err != nil {
			return nil, err
		}
		page.Messages = []*mailbox.Item{item}
	} else {
		notices := a.Box == "inbox" && a.Offset == 0
		if a.Notices != nil {
			notices = *a.Notices
		}
		if page, err = box.Read(ctx, agent, mailbox.Query{Sent: a.Box == "sent", Status: a.Status, Before: a.Offset, Limit: a.Limit,
			Wait: seconds(a.Wait), Notices: notices, Confirm: a.Ack}); err != nil {
			return nil, err
		}
	}
	if len(a.Fields) == 0 && !a.Summary && a.MaxChars == 0 {
		return page, nil
	}
	messages := make([]map[string]any, 0, len(page.Messages))
	for _, item := range page.Messages {
		encoded, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		var fields map[string]any
		if err := json.Unmarshal(encoded, &fields); err != nil {
			return nil, err
		}
		for _, name := range []string{"body", "note"} {
			content, _ := fields[name].(string)
			size := utf8.RuneCountInString(content)
			if a.Summary && size > 0 {
				delete(fields, name)
				fields[name+"_chars"] = size
			} else if a.MaxChars > 0 && size > a.MaxChars {
				fields[name], fields[name+"_chars"] = string([]rune(content)[:a.MaxChars]), size
			}
		}
		for name := range fields {
			if len(a.Fields) != 0 && !slices.Contains(a.Fields, name) {
				delete(fields, name)
			}
		}
		messages = append(messages, fields)
	}
	return map[string]any{"messages": messages, "notices": page.Notices, "next_offset": page.NextOffset}, nil
}
