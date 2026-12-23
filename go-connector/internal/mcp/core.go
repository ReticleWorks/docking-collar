package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/dispatch"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

const (
	capabilitiesTool = "connector_capabilities"
	bootstrapTool    = "session_bootstrap"
)

// CapabilityFacts supplies the deployment facts connector_capabilities
// reports beside the caller's row and tools (release, build, serving copy).
type CapabilityFacts func(ctx context.Context, p authority.Principal, profile string) map[string]any

var coreTools = []tool{
	localTool(capabilitiesTool, "Discover your authenticated row, grants, serving copy, and callable tools. Use manifest=true for compact caller-only discovery, service=<name> for one service's tools, or brief=false for the full projection.",
		`{"type":"object","properties":{"client":{"type":"string","description":"Your own row name; omit for the caller."},"brief":{"type":"boolean","default":true},"cursor":{"type":"string","description":"next_cursor from an earlier brief page."},"limit":{"type":"integer","minimum":1,"default":10},"service":{"type":"string","description":"One service name, for example messages or files."},"manifest":{"type":"boolean","default":false}},"additionalProperties":false}`, true),
	localTool(bootstrapTool, "Get a capabilities brief and, when available, your pending messages.",
		`{"type":"object","properties":{},"additionalProperties":false}`, true),
}

// visibleTools applies the transport's discovery ceiling to the per-request
// catalog. Invocation still checks the actual arguments and current grants.
func (s *Server) visibleTools(ctx context.Context, p authority.Principal, profile string) []tool {
	tools := s.tools(ctx, p, profile)
	visible, _ := ctx.Value(controlVisibility{}).(func(string, json.RawMessage) bool)
	if visible == nil {
		return tools
	}
	return slices.DeleteFunc(tools, func(t tool) bool { return !visible(t.Name, nil) })
}

func (s *Server) visibleNames(ctx context.Context, p authority.Principal, profile string) []string {
	var names []string
	for _, t := range s.visibleTools(ctx, p, profile) {
		names = append(names, t.Name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// capabilities is connector_capabilities: the caller's row, effective grants
// and callable tools under the current policy and profile, plus the serving
// facts. Another row's projection is not disclosed.
func (s *Server) capabilities(ctx context.Context, id, raw json.RawMessage, p authority.Principal, profile, action string, refuse func(string) outcome) outcome {
	a := struct {
		Client   string `json:"client"`
		Brief    *bool  `json:"brief"`
		Cursor   string `json:"cursor"`
		Limit    *int   `json:"limit"`
		Service  string `json:"service"`
		Manifest bool   `json:"manifest"`
	}{}
	if strictObject(raw, &a) != nil {
		return refuse("Provide only client, brief, cursor, limit, service and manifest.")
	}
	brief := a.Brief == nil || *a.Brief
	limit := 10
	if a.Limit != nil {
		limit = *a.Limit
	}
	if limit < 1 || a.Cursor != "" && !brief {
		return refuse("use a positive limit and a cursor only for a brief capabilities page")
	}
	if a.Client != "" && a.Client != p.Identity {
		return refuse("Unknown connector client")
	}
	if a.Manifest && (a.Client != "" || a.Cursor != "" || !brief) {
		return refuse("manifest is caller-only and cannot be combined with client, cursor or brief=false")
	}
	names := s.visibleNames(ctx, p, profile)
	service := strings.TrimSpace(a.Service)
	if service != "" {
		var kept []string
		for _, name := range names {
			if discoveryFamily(name) == service {
				kept = append(kept, name)
			}
		}
		if !knownService(service) {
			return refuse("Unknown connector service")
		}
		names = kept
	}
	groups := map[string][]string{}
	for _, name := range names {
		family := discoveryFamily(name)
		groups[family] = append(groups[family], name)
	}
	grants := effectiveGrants(p.Row)
	caller := map[string]any{"agent": p.Identity, "effective_grants": grants, "tool_profile": groups}
	if profile != "" {
		caller["profiles"] = strings.Split(profile, ",")
	}
	out := map[string]any{}
	if s.Capabilities != nil {
		for k, v := range s.Capabilities(ctx, p, profile) {
			out[k] = v
		}
	}
	out["caller"] = caller
	// Standalone capability calls do not necessarily load remote catalogs.
	// Avoid a network request or disclosing any unavailable service names.
	if len(p.Row.Services) > 0 && (service == "" || service == "services") {
		for _, scope := range p.Row.Services {
			if !slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, "svc_"+scope+"_") }) {
				out["discovery_incomplete"] = true
				break
			}
		}
	}
	if service != "" {
		out["service"] = service
		out["granted"] = len(names) > 0
		out["tools"] = names
		return toolSuccess(id, capabilitiesTool, out, false, action)
	}
	if a.Manifest {
		return toolSuccess(id, capabilitiesTool, out, false, action)
	}
	if s.CallerFacts != nil {
		for key, value := range s.CallerFacts(ctx, p, profile, brief) {
			caller[key] = value
		}
	}
	caller["type"] = p.Row.Type
	caller["tool_count"] = len(names)
	if brief {
		start := 0
		if a.Cursor != "" {
			start = slices.Index(names, a.Cursor) + 1
			if start == 0 {
				return refuse("cursor must be the next_cursor value of an earlier page")
			}
		}
		end := min(len(names), start+limit)
		page := names[start:end]
		var next any
		if end < len(names) {
			next = page[len(page)-1]
		}
		caller["tools"] = page
		out["next_cursor"] = next
	} else {
		caller["tools"] = names
	}
	return toolSuccess(id, capabilitiesTool, out, false, action)
}

// Dynamic native registrations need a selectable family even when they
// have no entry in the bounded telemetry census.
func discoveryFamily(name string) string {
	_, family := dispatch.Route(name)
	if family == "" || family == "unknown" {
		return "connector"
	}
	return family
}

func knownService(name string) bool {
	for _, family := range dispatch.Families() {
		if family == name {
			return true
		}
	}
	return name == "connector"
}

// effectiveGrants is the row's public grant projection: every grant field it
// sets, without zero values. A row holds no credential material.
func effectiveGrants(row authority.Row) map[string]any {
	raw, err := json.Marshal(row)
	if err != nil {
		return map[string]any{}
	}
	var fields map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&fields) != nil {
		return map[string]any{}
	}
	for k, v := range fields {
		if v == nil || reflect.ValueOf(v).IsZero() {
			delete(fields, k)
			continue
		}
		switch x := v.(type) {
		case []any:
			if len(x) == 0 {
				delete(fields, k)
			}
		case map[string]any:
			if len(x) == 0 {
				delete(fields, k)
			}
		}
	}

	return fields
}

// bootstrap is session_bootstrap: local reads, each through its own full
// call path (grants, profile, receipts), refusals included.
func (s *Server) bootstrap(ctx context.Context, req request, raw json.RawMessage, p authority.Principal, current authenticate, action string, refuse func(string) outcome) outcome {
	if strictObject(raw, &struct{}{}) != nil || ctx.Value(asyncKey{}) == true {
		return refuse("session_bootstrap takes no arguments.")
	}
	calls := []invocation{{capabilitiesTool, json.RawMessage(`{}`)}}
	if slices.Contains(s.visibleNames(ctx, p, profileOf(ctx)), "agent_message_inbox") {
		calls = append(calls, invocation{"agent_message_inbox", json.RawMessage(`{"status":"pending"}`)})
	}
	results := make([]map[string]any, 0, len(calls))
	for _, call := range calls {
		entry := map[string]any{"tool": call.Name, "ok": false, "text": "call did not run"}
		results = append(results, entry)
		latest, err := current()
		if err != nil || latest.Identity != p.Identity {
			return refuse("Grant changed during session_bootstrap.")
		}
		inner := req
		inner.Params, _ = json.Marshal(call)
		result := s.call(ctx, inner, latest, current, envelope.NewActionID())
		if result.wire == nil {
			continue
		}
		if result.wire.Error != nil {
			entry["text"] = result.wire.Error.Message
			continue
		}
		wire, ok := result.wire.Result.(toolResult)
		if !ok {
			continue
		}
		texts := make([]string, 0, len(wire.Content))
		for _, block := range wire.Content {
			if block.Type == "text" {
				texts = append(texts, block.Text)
			}
		}
		entry["ok"], entry["text"] = !wire.IsError, strings.Join(texts, "\n")
	}
	out := map[string]any{"capabilities": results[0]}
	if len(results) == 2 {
		out["inbox"] = results[1]
	}
	return toolSuccess(req.ID, bootstrapTool, out, false, action)
}
