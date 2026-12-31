package mcp

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/version"
)

const (
	bootstrapTool = "session_bootstrap"
	batchLimit    = 32
)

type callFrame struct {
	req     request
	args    json.RawMessage
	caller  authority.Principal
	current authenticate
	action  string
	refused func(string) outcome
}

type builtin struct {
	tool tool
	// run is nil for call_tool, which parseCall has already unwrapped.
	run func(*Server, context.Context, callFrame) outcome
}

var builtins = map[string]builtin{}

// The handlers list the built-in tools themselves, so the table is filled here
// rather than in its declaration.
func init() {
	add := func(name, description, schema string, read bool, run func(*Server, context.Context, callFrame) outcome) {
		builtins[name] = builtin{tool{name, description, json.RawMessage(schema),
			Annotations{ReadOnly: read, Idempotent: read, Destructive: !read}, Connector}, run}
	}
	add(authority.CapabilitiesTool, "Show who you are, your grants and the tools you can call. Pass service to list one group: files, messages, services or connector.",
		`{"type":"object","properties":{"service":{"type":"string","enum":["files","messages","services","connector"]},"cursor":{"type":"string","description":"next_cursor from an earlier page."},"limit":{"type":"integer","minimum":1,"default":50}},"additionalProperties":false}`,
		true, (*Server).capabilities)
	add(bootstrapTool, "Start a session: your capabilities and, when messaging is available, your pending messages.",
		`{"type":"object","properties":{},"additionalProperties":false}`, true, (*Server).bootstrap)
	add("describe_tool", "List the tools you can call, or describe the named ones with their input schemas.",
		`{"type":"object","properties":{"name":{"type":"string"},"names":{"type":"array","items":{"type":"string"}}},"additionalProperties":false}`,
		true, (*Server).describe)
	add("call_tool", "Call one tool by name.",
		`{"type":"object","properties":{"name":{"type":"string"},"arguments":{"type":"object"}},"required":["name"],"additionalProperties":false}`, false, nil)
	add("connector_batch", "Run up to 32 local reads in order.",
		`{"type":"object","properties":{"calls":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","properties":{"tool":{"type":"string"},"arguments":{"type":"object"}},"required":["tool"],"additionalProperties":false}}},"required":["calls"],"additionalProperties":false}`,
		true, (*Server).batch)
}

func (s *Server) describe(ctx context.Context, f callFrame) outcome {
	var a struct {
		Name  string   `json:"name"`
		Names []string `json:"names"`
	}
	if strictObject(f.args, &a) != nil {
		return f.refused("Pass name or names, or nothing to list every tool.")
	}
	if a.Name != "" {
		a.Names = append(a.Names, a.Name)
	}
	var items []any
	for _, t := range portable(s.visible(ctx, f.caller)) {
		if len(a.Names) == 0 {
			items = append(items, t.Name)
		} else if slices.Contains(a.Names, t.Name) {
			items = append(items, t)
		}
	}
	if len(items) == 0 {
		return f.refused("Tool unavailable to this agent. Call describe_tool without arguments to list the tools it can call.")
	}
	return toolSuccess(f.req.ID, "describe_tool", map[string]any{"tools": items}, false, f.action)
}

func (s *Server) capabilities(ctx context.Context, f callFrame) outcome {
	a := struct {
		Service string `json:"service"`
		Cursor  string `json:"cursor"`
		Limit   int    `json:"limit"`
	}{Limit: 50}
	if strictObject(f.args, &a) != nil || a.Limit < 1 {
		return f.refused("Pass only service, cursor and a positive limit.")
	}
	if a.Service != "" && !slices.Contains([]Family{Files, Messages, Services, Connector}, Family(a.Service)) {
		return f.refused("service must be files, messages, services or connector.")
	}
	var names []string
	for _, t := range s.visible(ctx, f.caller) {
		if a.Service == "" || t.family == Family(a.Service) {
			names = append(names, t.Name)
		}
	}
	start := 0
	if a.Cursor != "" {
		if start = slices.Index(names, a.Cursor) + 1; start == 0 {
			return f.refused("cursor must be the next_cursor value of an earlier page.")
		}
	}
	page := names[start:min(len(names), start+a.Limit)]
	var next any
	if start+len(page) < len(names) {
		next = page[len(page)-1]
	}
	caller := map[string]any{"agent": f.caller.Identity, "grants": grants(f.caller.Row)}
	if profile := profileOf(ctx); profile != "" {
		caller["profiles"] = strings.Split(profile, ",")
	}
	out := map[string]any{"version": version.Version, "caller": caller, "tool_count": len(names), "tools": page, "next_cursor": next}
	if s.CallerFacts != nil {
		for key, value := range s.CallerFacts() {
			out[key] = value
		}
	}
	return toolSuccess(f.req.ID, authority.CapabilitiesTool, out, false, f.action)
}

// grants is the agent's own policy row without its empty fields. A row holds
// no credential.
func grants(row authority.Row) map[string]any {
	raw, _ := json.Marshal(row)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for name, value := range fields {
		if value == nil || value == "" || value == false {
			delete(fields, name)
		}
	}
	return fields
}

// bootstrap runs its reads through the full call path, refusals included.
func (s *Server) bootstrap(ctx context.Context, f callFrame) outcome {
	if strictObject(f.args, &struct{}{}) != nil {
		return f.refused("session_bootstrap takes no arguments.")
	}
	const inbox = "agent_message_inbox"
	calls := map[string]invocation{"capabilities": {authority.CapabilitiesTool, json.RawMessage("{}")}}
	if slices.ContainsFunc(s.visible(ctx, f.caller), func(t tool) bool { return t.Name == inbox }) {
		calls["inbox"] = invocation{inbox, json.RawMessage(`{"status":"pending"}`)}
	}
	out := map[string]any{}
	for field, call := range calls {
		result, ok := s.nested(ctx, f, call)
		if !ok {
			return f.refused("Your grant changed during session_bootstrap.")
		}
		out[field] = result
	}
	return toolSuccess(f.req.ID, bootstrapTool, out, false, f.action)
}

// nested runs one more call for the same request after a fresh admission.
func (s *Server) nested(ctx context.Context, f callFrame, call invocation) (any, bool) {
	latest, err := f.current()
	if err != nil || latest.Identity != f.caller.Identity {
		return nil, false
	}
	inner := f.req
	inner.Params, _ = json.Marshal(call)
	return s.call(ctx, inner, latest, f.current, envelope.NewActionID()).wire.Result, true
}

func (s *Server) batch(ctx context.Context, f callFrame) outcome {
	var a struct {
		Calls []json.RawMessage `json:"calls"`
	}
	if strictObject(f.args, &a) != nil || len(a.Calls) < 1 || len(a.Calls) > batchLimit {
		return f.refused("Provide 1 to 32 reads.")
	}
	planned := make([]invocation, 0, len(a.Calls))
	for _, raw := range a.Calls {
		var entry struct {
			Tool string          `json:"tool"`
			Args json.RawMessage `json:"arguments"`
		}
		if strictObject(raw, &entry) != nil {
			return f.refused("Each batch entry needs a tool and optional arguments.")
		}
		wrapped, _ := json.Marshal(invocation{entry.Tool, defaultArgs(entry.Args)})
		call, err := s.parseCall(wrapped)
		if err != nil || !s.tools[call.Name].BatchSafe && call.Name != "describe_tool" && call.Name != authority.CapabilitiesTool {
			return f.refused("Only local reads can run in a batch.")
		}
		planned = append(planned, call)
	}
	results := make([]any, 0, len(planned))
	for _, call := range planned {
		result, ok := s.nested(ctx, f, call)
		if !ok {
			return f.refused("Your grant changed during the batch.")
		}
		results = append(results, result)
	}
	return toolSuccess(f.req.ID, "connector_batch", map[string]any{"results": results}, false, f.action)
}

func defaultArgs(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}
