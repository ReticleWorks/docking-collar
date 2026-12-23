package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/seatpolicy"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

type profileKey struct{}
type asyncKey struct{}

func profileOf(ctx context.Context) string { p, _ := ctx.Value(profileKey{}).(string); return p }

func parseProfile(values []string) (string, bool) { return authority.ParseProfile(values) }

func permits(profile, name string) bool { return authority.Permits(profile, name) }

type invocation struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"arguments"`
}

func parseCall(raw json.RawMessage) (invocation, error) {
	var call invocation
	if json.Unmarshal(raw, &call) != nil {
		return call, errors.New("invalid tool parameters")
	}
	// Resolve call_tool and <domain>_call wrappers to the innermost tool here, before every
	// authorization check downstream: the inner name and arguments are re-authorized as themselves.
	for steps := 0; steps < 8; steps++ {
		if call.Name == "call_tool" {
			var inner invocation
			if strictObject(call.Args, &inner) != nil || inner.Name == "call_tool" {
				return call, errors.New("invalid nested tool")
			}
			call = inner
			continue
		}
		if IsRouterName(call.Name) {
			var inner invocation
			if strictObject(call.Args, &inner) != nil || IsRouterName(inner.Name) ||
				compactDomainOf(inner.Name) != strings.TrimSuffix(call.Name, "_call") {
				return call, errors.New("invalid nested tool")
			}
			call = inner
			continue
		}
		break
	}
	if call.Name == "call_tool" || IsRouterName(call.Name) {
		return call, errors.New("invalid nested tool")
	}
	if !toolName.MatchString(call.Name) {
		return call, errors.New("invalid name")
	}
	if len(call.Args) == 0 {
		call.Args = json.RawMessage("{}")
	}
	return call, nil
}

func localTool(name, description, schema string, read bool) tool {
	return tool{name, description, json.RawMessage(schema), map[string]bool{"readOnlyHint": read, "openWorldHint": false}}
}

var commonTools = []tool{
	localTool("describe_tool", "List effective tools or describe named tools.", `{"type":"object","properties":{"name":{"type":"string"},"names":{"type":"array","items":{"type":"string"}}},"additionalProperties":false}`, true),
	localTool("call_tool", "Call one effective tool by name.", `{"type":"object","properties":{"name":{"type":"string"},"arguments":{"type":"object"}},"required":["name"],"additionalProperties":false}`, false),
	localTool("connector_batch", "Run up to 32 effective reads in order.", `{"type":"object","properties":{"calls":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","properties":{"tool":{"type":"string"},"arguments":{"type":"object"}},"required":["tool"],"additionalProperties":false}}},"required":["calls"],"additionalProperties":false}`, true),
}

func (s *Server) catalog(p authority.Principal, profile string, tools []tool) []tool {
	tools = append(tools, commonTools...)
	tools = append(tools, coreTools...)
	return slices.DeleteFunc(tools, func(t tool) bool {
		return !permits(profile, t.Name) || !s.permitsLocalTool(p, profile, t.Name)
	})
}

func (s *Server) describe(ctx context.Context, id, raw json.RawMessage, p authority.Principal, profile, action string, refuse func(string) outcome) outcome {
	var a struct {
		Name  string   `json:"name"`
		Names []string `json:"names"`
	}
	if strictObject(raw, &a) != nil {
		return refuse("Invalid description request.")
	}
	if a.Name != "" {
		a.Names = append(a.Names, a.Name)
	}
	var items []any
	for _, t := range s.visibleTools(ctx, p, profile) {
		if len(a.Names) == 0 {
			items = append(items, t.Name)
		} else if slices.Contains(a.Names, t.Name) {
			items = append(items, t)
		}
	}
	if len(items) == 0 {
		return refuse("Tool unavailable.")
	}
	return toolSuccess(id, "describe_tool", map[string]any{"tools": items}, false, action)
}

func (s *Server) batch(ctx context.Context, req request, raw json.RawMessage, p authority.Principal, current authenticate, action string, refuse func(string) outcome) outcome {
	var a struct {
		Calls []json.RawMessage `json:"calls"`
	}
	if strictObject(raw, &a) != nil || len(a.Calls) < 1 || len(a.Calls) > 32 || ctx.Value(asyncKey{}) == true {
		return refuse("Provide 1 to 32 synchronous reads.")
	}
	reads := map[string]bool{}
	// A target-scoped read can be allowed only with its actual arguments.
	visible, _ := ctx.Value(controlVisibility{}).(func(string, json.RawMessage) bool)
	for _, t := range s.tools(ctx, p, profileOf(ctx)) {
		reads[t.Name] = t.Annotations["readOnlyHint"]
	}
	planned := make([]request, 0, len(a.Calls))
	for _, raw := range a.Calls {
		var entry struct {
			Tool string          `json:"tool"`
			Args json.RawMessage `json:"arguments"`
		}
		if strictObject(raw, &entry) != nil {
			return refuse("Invalid batch member.")
		}
		inner := req
		if len(entry.Args) == 0 {
			entry.Args = json.RawMessage("{}")
		}
		inner.Params, _ = json.Marshal(invocation{entry.Tool, entry.Args})
		call, err := parseCall(inner.Params)
		if err != nil || call.Name == "connector_batch" || call.Name == bootstrapTool || !reads[call.Name] ||
			(visible != nil && !visible(call.Name, call.Args)) {
			return refuse("Batch member unavailable or not a read.")
		}
		if native, ok := s.nativeTool(ctx, call.Name); ok && (!native.BatchSafe || !native.matches(call.Args)) {
			return refuse("This tool or argument set cannot run in a batch.")
		}
		planned = append(planned, inner)
	}
	results := make([]any, 0, len(planned))
	for _, inner := range planned {
		latest, err := current()
		if err != nil || latest.Identity != p.Identity {
			return refuse("Batch grant changed.")
		}
		result := s.call(ctx, inner, latest, current, envelope.NewActionID())
		if result.wire == nil || result.wire.Error != nil {
			return refuse("Batch member could not complete.")
		}
		results = append(results, result.wire.Result)
	}
	return toolSuccess(req.ID, "connector_batch", map[string]any{"results": results}, false, action)
}

func isPersonal(profile string) bool {
	return seatpolicy.Standalone(profile)
}
