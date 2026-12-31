package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
)

// A Family groups tools for profiles, compact discovery and capabilities.
type Family string

const (
	Files     Family = "files"
	Messages  Family = "messages"
	Services  Family = "services"
	Connector Family = "connector"
)

// NativeTool is one registered tool. Allow answers whether the agent holds the
// tool's grant. Handle must check the grant again before a side effect and
// before it returns protected data.
type NativeTool struct {
	Name        string
	Family      Family
	Description string
	InputSchema json.RawMessage
	Annotations Annotations
	// Profiles optionally limits the tool to these tool profiles. "full" is the
	// name of a session that selects no profile.
	Profiles []string
	Allow    func(authority.Principal) bool
	// AuthorizeAs resolves an alias to the name the policy decides on.
	AuthorizeAs func(json.RawMessage) string
	// Denied optionally records a refused call and says which grant is missing.
	Denied func(context.Context, NativeCall) string
	// BatchSafe permits a read inside connector_batch.
	BatchSafe bool
	// Unlisted keeps a callable alias out of tools/list, so a client sees each
	// tool once under its canonical name.
	Unlisted bool
	Handle   func(context.Context, NativeCall) NativeResult
}

type NativeCall struct {
	Arguments      json.RawMessage
	Principal      authority.Principal
	ActionID       string
	Reauthenticate func() (authority.Principal, error)
}

type NativeResult struct {
	// ResultTool names the canonical tool in the provenance marker of an alias.
	ResultTool string
	// Text returns plain text.
	Text *string
	// External marks Value as data from outside the server.
	External bool
	Value    any
	Problem  *envelope.Envelope
	Message  string
}

// Register adds a tool before the server starts. It rejects a name that is
// already taken, including the built-in and compact router names.
func (s *Server) Register(tool NativeTool) error {
	var schema map[string]json.RawMessage
	if !toolName.MatchString(tool.Name) || tool.Family == "" || tool.Allow == nil || tool.Handle == nil ||
		json.Unmarshal(tool.InputSchema, &schema) != nil || schema == nil {
		return fmt.Errorf("invalid tool definition %q", tool.Name)
	}
	_, taken := s.tools[tool.Name]
	if _, builtin := builtins[tool.Name]; builtin || taken || isRouter(tool.Name) {
		return fmt.Errorf("two tools are named %q", tool.Name)
	}
	s.tools[tool.Name] = tool
	return nil
}

func (s *Server) permits(p authority.Principal, name string) bool {
	policy, err := s.policy.Current()
	if err != nil {
		return false
	}
	fresh, err := policy.ActivePrincipal(p.Identity, p.KeyID)
	return err == nil && policy.AllowsOperation(fresh, name)
}

// visible lists the tools this agent can call now under its profile.
func (s *Server) visible(ctx context.Context, p authority.Principal) []tool {
	profile := profileOf(ctx)
	var tools []tool
	for name, builtin := range builtins {
		if s.permits(p, name) {
			tools = append(tools, builtin.tool)
		}
	}
	for name, def := range s.tools {
		if !def.Unlisted && inProfile(profile, def) && def.Allow(p) && s.permits(p, name) {
			tools = append(tools, tool{def.Name, def.Description, def.InputSchema, def.Annotations, def.Family})
		}
	}
	// call_tool can reach any visible service.
	for i := range tools {
		if tools[i].Name == "call_tool" {
			tools[i].Annotations.OpenWorld = slices.ContainsFunc(tools, func(t tool) bool { return t.Annotations.OpenWorld })
		}
	}
	slices.SortFunc(tools, func(a, b tool) int { return strings.Compare(a.Name, b.Name) })
	return tools
}

// call runs one tool as the authenticated agent.
func (s *Server) call(ctx context.Context, req request, principal authority.Principal, current authenticate, actionID string) outcome {
	refused := func(message string) outcome {
		return toolError(req.ID, message, envelope.New("CALL_REFUSED", envelope.NotDispatched, false, actionID))
	}
	params, err := s.parseCall(req.Params)
	if err != nil {
		return refused("Invalid tool name or arguments.")
	}
	const unavailable = "Tool unavailable to this agent. Use describe_tool to list the tools it can call."
	if builtin, ok := builtins[params.Name]; ok {
		if !s.permits(principal, params.Name) || builtin.run == nil {
			return refused(unavailable)
		}
		return builtin.run(s, ctx, callFrame{req, params.Args, principal, current, actionID, refused})
	}
	def, ok := s.tools[params.Name]
	if !ok {
		return refused(unavailable)
	}
	if !inProfile(profileOf(ctx), def) {
		return refused(fmt.Sprintf("The tool profile %q does not include %s.", profileOf(ctx), params.Name))
	}
	canonical := def.Name
	if def.AuthorizeAs != nil {
		canonical = def.AuthorizeAs(params.Args)
	}
	call := NativeCall{params.Args, principal, actionID, func() (authority.Principal, error) {
		latest, err := current()
		if err != nil || latest.Identity != principal.Identity || !s.permits(latest, canonical) {
			return authority.Principal{}, authority.ErrRefused
		}
		return latest, nil
	}}
	if allowed := def.Allow(principal); !allowed || !s.permits(principal, canonical) {
		message := "The policy's deny list or tools allowlist excludes " + canonical + "."
		if def.Denied != nil {
			if reason := def.Denied(ctx, call); !allowed {
				message = reason
			}
		} else if !allowed {
			message = unavailable
		}
		return refused(message)
	}
	result := s.safeHandle(ctx, def, call)
	name := def.Name
	if result.ResultTool != "" {
		name = result.ResultTool
	}
	if result.Problem != nil {
		return markedError(req.ID, name, result.Message, *result.Problem)
	}
	if result.Text != nil {
		text, marker := envelope.WrapText(name, *result.Text)
		return success(req.ID, toolResult{Content: []textBlock{{"text", text}}, Meta: map[string]any{markerKey(name): marker}})
	}
	return toolSuccess(req.ID, name, result.Value, result.External, actionID)
}

// safeHandle runs one handler and returns a structured failure after a panic.
func (s *Server) safeHandle(ctx context.Context, tool NativeTool, call NativeCall) (result NativeResult) {
	defer func() {
		if recovered := recover(); recovered != nil {
			// The panic type and stack go to the server log only. The value can
			// carry caller data, so it goes nowhere.
			fmt.Fprintf(os.Stderr, "collar: tool %s panicked (%T); returned CALL_FAILED\n%s", tool.Name, recovered, debug.Stack())
			problem := envelope.New("CALL_FAILED", envelope.Unknown, false, call.ActionID)
			result = NativeResult{Problem: &problem,
				Message: "The tool failed unexpectedly inside Docking Collar. Its outcome is unknown; read the action receipt before retrying."}
		}
	}()
	return tool.Handle(ctx, call)
}

type profileKey struct{}

func profileOf(ctx context.Context) string { p, _ := ctx.Value(profileKey{}).(string); return p }

// profiles are the X-Agent-Profile values. A profile narrows what a session
// sees and can call; it never adds a grant.
var profiles = map[string][]Family{
	"core":      {Files, Messages},
	"files":     {Files},
	"messaging": {Messages},
}

func inProfile(selected string, tool NativeTool) bool {
	if tool.Family == Connector {
		return true
	}
	if selected == "" {
		return len(tool.Profiles) == 0 || slices.Contains(tool.Profiles, "full")
	}
	for name := range strings.SplitSeq(selected, ",") {
		if slices.Contains(profiles[name], tool.Family) || slices.Contains(tool.Profiles, name) {
			return true
		}
	}
	return false
}

// parseProfile reads a comma-separated union of profiles.
func parseProfile(values []string) (string, bool) {
	if len(values) == 0 {
		return "", true
	}
	if len(values) != 1 {
		return "", false
	}
	names := strings.Split(strings.ToLower(values[0]), ",")
	for i, name := range names {
		names[i] = strings.TrimSpace(name)
		if _, ok := profiles[names[i]]; !ok {
			return "", false
		}
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ","), true
}

// A compact listing offers one router per family instead of every tool.
var routerNames = map[Family]string{Files: "files_call", Messages: "messaging_call", Services: "services_call", Connector: "core_call"}

func isRouter(name string) bool {
	return slices.Contains(slices.Collect(maps.Values(routerNames)), name)
}

type compactKey struct{}

// WithCompact makes tools/list return one router per family.
func WithCompact(ctx context.Context, compact bool) context.Context {
	return context.WithValue(ctx, compactKey{}, compact)
}

func compactOf(ctx context.Context) bool { v, _ := ctx.Value(compactKey{}).(bool); return v }

func routers(tools []tool) []tool {
	grouped := map[Family][]string{}
	hints := map[Family]Annotations{}
	for _, t := range tools {
		// A router promises only what every tool in the group can promise.
		h, ok := hints[t.family]
		if !ok {
			h = Annotations{ReadOnly: true, Idempotent: true}
		}
		h.ReadOnly = h.ReadOnly && t.Annotations.ReadOnly
		h.Idempotent = h.Idempotent && t.Annotations.Idempotent
		h.Destructive = h.Destructive || t.Annotations.Destructive
		h.OpenWorld = h.OpenWorld || t.Annotations.OpenWorld
		hints[t.family] = h
		grouped[t.family] = append(grouped[t.family], t.Name)
	}
	var out []tool
	for _, family := range []Family{Files, Messages, Services, Connector} {
		if len(grouped[family]) == 0 {
			continue
		}
		schema, _ := json.Marshal(map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":      map[string]any{"type": "string", "enum": grouped[family]},
				"arguments": map[string]any{"type": "object"},
			},
			"required": []string{"name", "arguments"}, "additionalProperties": false,
		})
		out = append(out, tool{Name: routerNames[family], Annotations: hints[family], InputSchema: json.RawMessage(schema), family: family,
			Description: fmt.Sprintf("Call one of the %s tools by name. For its arguments, call core_call with name describe_tool first.", family)})
	}
	return out
}

func (s *Server) familyOf(name string) Family {
	if _, ok := builtins[name]; ok {
		return Connector
	}
	return s.tools[name].Family
}

type invocation struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"arguments"`
}

// parseCall unwraps call_tool and the compact routers, so every later check
// sees the inner tool and its arguments.
func (s *Server) parseCall(raw json.RawMessage) (invocation, error) {
	var call invocation
	if err := json.Unmarshal(raw, &call); err != nil {
		return call, err
	}
	for range 2 { // a router can hold call_tool, which holds the tool
		if call.Name != "call_tool" && !isRouter(call.Name) {
			break
		}
		var inner invocation
		if err := strictObject(call.Args, &inner); err != nil {
			return call, err
		}
		if isRouter(inner.Name) || isRouter(call.Name) && routerNames[s.familyOf(inner.Name)] != call.Name {
			return call, fmt.Errorf("%s cannot call this tool", call.Name)
		}
		call = inner
	}
	if call.Name == "call_tool" || !toolName.MatchString(call.Name) {
		return call, fmt.Errorf("invalid tool name")
	}
	if len(call.Args) == 0 || string(call.Args) == "null" {
		call.Args = json.RawMessage("{}")
	}
	return call, nil
}
