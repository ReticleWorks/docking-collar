package collar

import (
	"context"
	"errors"
	"net/url"
	"slices"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/mcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/tools/msgengine"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/tools/semaphore"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

type mailbox struct{ store *authority.Store }

func (d mailbox) principal(actor string) (*authority.Policy, authority.Principal, bool) {
	policy, err := d.store.Current()
	if err != nil {
		return nil, authority.Principal{}, false
	}
	p, err := policy.ActivePrincipal(actor, "")
	return policy, p, err == nil
}

func (d mailbox) Known(actor string) bool { _, _, ok := d.principal(actor); return ok }

func (d mailbox) Rows() []string {
	policy, err := d.store.Current()
	if err != nil {
		return nil
	}
	var rows []string
	for name := range policy.Rows {
		if d.MessagesGranted(name) {
			rows = append(rows, name)
		}
	}
	slices.Sort(rows)
	return rows
}

func (d mailbox) Resolve(name string) string {
	policy, err := d.store.Current()
	if err != nil {
		return ""
	}
	if alias := policy.Aliases[name]; alias != "" {
		name = alias
	}
	if !d.Known(name) {
		return ""
	}
	return name
}

func (d mailbox) messages(actor, tool string) bool {
	doc, p, ok := d.principal(actor)
	return ok && p.Row.Messages && doc.AllowsOperation(p, "", tool, "")
}

func (d mailbox) MessagesGranted(actor string) bool { return d.messages(actor, msgengine.InboxTool) }
func (d mailbox) ReplyGranted(actor string) bool    { return d.messages(actor, "agent_message_reply") }

func (d mailbox) Admin(actor string) bool {
	_, p, ok := d.principal(actor)
	return ok && p.Row.Messages && p.Row.MessagesAdmin
}

func (d mailbox) PlatformPublish(actor string) bool {
	_, p, ok := d.principal(actor)
	return ok && p.Row.Messages && p.Row.MessagesPlatform
}

func (a *application) registerMessaging(ctx context.Context) error {
	var client *natsclient.Client
	a.server.CallerFacts = func(_ context.Context, _ authority.Principal, _ string, _ bool) map[string]any {
		state := "unconfigured"
		if client != nil {
			state = "unavailable"
			if client.Connected() {
				state = "ready"
			}
		}
		return map[string]any{"messaging": state}
	}
	config := a.config.Messaging
	if config.URL == "" {
		return nil
	}
	u, err := url.Parse(config.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		u.Scheme != "tls" && !(u.Scheme == "nats" && loopback(u.Hostname())) ||
		config.Provision && !loopback(u.Hostname()) {
		return errors.New("invalid JetStream configuration")
	}
	password := ""
	if config.PasswordRef != "" {
		password, err = a.credential(ctx, config.PasswordRef)
		if err != nil {
			return errors.New("JetStream credential unavailable")
		}
	}
	client, err = natsclient.Connect(natsclient.Config{URL: config.URL, User: config.User, Password: password})
	if err != nil {
		return errors.New("JetStream unavailable")
	}
	a.cleanup = append(a.cleanup, func() error { client.Close(); return nil })
	if config.Provision {
		for _, spec := range localStreams() {
			if err := client.Provision(ctx, spec); err != nil {
				return errors.New("cannot provision local JetStream streams")
			}
		}
	}
	engine := msgengine.New(client, mailbox{store: &a.policy})
	var tools []semaphore.Tool
	msgengine.Register(func(tool semaphore.Tool) { tools = append(tools, tool) },
		semaphore.FilePolicy(a.config.Policy), engine)
	for _, tool := range tools {
		if err := a.server.RegisterNativeTool(mcp.NativeTool{
			Name: tool.Name, Description: tool.Description, InputSchema: tool.Schema,
			Allow: func(p authority.Principal, _ string) bool {
				return tool.Allowed(context.Background(), p)
			},
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
				p, err := call.Reauthenticate()
				if err != nil || !tool.Allowed(ctx, p) {
					return denied(call.ActionID)
				}
				value, failure := tool.Call(ctx, p, call.Arguments)
				if failure != nil {
					result := denied(call.ActionID)
					if failure.Dispatched {
						result = unknown(call.ActionID)
					}
					if clean, err := a.redact.Clean(failure.Message); err == nil {
						if reason, ok := clean.(string); ok && reason != "" {
							result.Message = reason
						}
					}
					return result
				}
				latest, err := call.Reauthenticate()
				if err != nil || latest.Identity != p.Identity || !tool.Allowed(ctx, latest) {
					return unknown(call.ActionID)
				}
				clean, err := a.redact.Clean(value)
				if err != nil {
					return unknown(call.ActionID)
				}
				return mcp.NativeResult{External: true, Value: clean}
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func localStreams() []natsclient.StreamSpec {
	return []natsclient.StreamSpec{
		{Name: "SCH", Subjects: []string{"sched.>", "fire.>"}, AllowSchedules: true, FileStorage: true},
		{Name: "INBOX", Subjects: []string{"dm.>", "outcome.>"}, AllowMsgTTL: true, AllowAtomic: true, AllowDirect: true,
			FileStorage: true, Sources: []natsclient.SourceSpec{{Stream: "SCH", TransformFrom: "fire.>", TransformTo: "timeout.>"}}},
		{Name: "TOPIC", Subjects: []string{"topic.>", "platform.>", "card.>"}, AllowMsgTTL: true,
			FileStorage: true, Sources: []natsclient.SourceSpec{{Stream: "INBOX", TransformFrom: "outcome._topic.>", TransformTo: ">"}}},
		{Name: "DLQ", Subjects: []string{"$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.>", "$JS.EVENT.ADVISORY.CONSUMER.MSG_TERMINATED.>", "wake.dead.>", "alert.>"},
			FileStorage: true},
	}
}
