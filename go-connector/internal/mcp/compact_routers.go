package mcp

import (
	"context"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/seatpolicy"
)

// With compact discovery active, tools/list emits these routers and parseCall resolves a
// <domain>_call invocation to its inner tool before every authorization check.
var compactDOMAINS = []string{"files", "mail", "research", "tasks", "messaging", "compute", "social", "core"}

var compactPrefixes = map[string][]string{
	"files":     {"fs_", "workspace_", "documents_", "datasets_"},
	"messaging": {"agent_", "session_"}, "mail": {"mail_"}, "social": {"social_"},
	"research": {"research_"}, "tasks": {"tasks_"}, "compute": {"compute_"},
}

var compactRouterNames = map[string]bool{"files_call": true, "mail_call": true, "research_call": true, "tasks_call": true, "messaging_call": true, "compute_call": true, "social_call": true, "core_call": true}

// IsRouterName reports whether name is a <domain>_call router.
func IsRouterName(name string) bool { return compactRouterNames[name] }

func compactDomainOf(name string) string {
	name = strings.TrimPrefix(name, "svc_")
	if len(name) > 11 && name[0] == 'w' && name[11] == '_' { // w<10 lowercase hex>_ write alias
		hex := true
		for _, c := range name[1:11] {
			hex = hex && (c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
		}
		if hex {
			return "files"
		}
	}
	for _, domain := range compactDOMAINS {
		for _, prefix := range compactPrefixes[domain] {
			if strings.HasPrefix(name, prefix) {
				return domain
			}
		}
	}
	return "core"
}

// Router wire shapes marshal in Python's actual wire field order: the MCP SDK's negotiated-version
// WireModels declare Tool fields alphabetically (_meta, description, inputSchema, name, title) and
// InputSchema fields properties, required, type with extra keys (additionalProperties) after, so Go
// struct field order below reproduces the Python/FastMCP wire bytes exactly (raw parity, no sorting).
type routerSchema struct {
	Properties           map[string]any `json:"properties"`
	Required             []string       `json:"required"`
	Type                 string         `json:"type"`
	AdditionalProperties bool           `json:"additionalProperties"`
}

type compactRouter struct {
	Meta        map[string]any `json:"_meta"`
	Description string         `json:"description"`
	InputSchema routerSchema   `json:"inputSchema"`
	Name        string         `json:"name"`
	Title       string         `json:"title"`
}

func compactRouterList(names []string) []compactRouter {
	grouped := map[string][]string{}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	for _, name := range slices.Compact(sorted) {
		if !compactRouterNames[name] {
			grouped[compactDomainOf(name)] = append(grouped[compactDomainOf(name)], name)
		}
	}
	tools := []compactRouter{}
	for _, domain := range compactDOMAINS {
		enum, ok := grouped[domain]
		if !ok {
			continue
		}
		enumAny := make([]any, len(enum))
		for i, s := range enum {
			enumAny[i] = s
		}
		tools = append(tools, compactRouter{
			Meta:        map[string]any{"fastmcp": map[string]any{"tags": []string{}}},
			Description: "Call a " + domain + " tool by name.",
			InputSchema: routerSchema{
				Properties: map[string]any{
					"arguments": map[string]any{"type": "object"},
					"name":      map[string]any{"enum": enumAny, "type": "string"},
				},
				Required:             []string{"name", "arguments"},
				Type:                 "object",
				AdditionalProperties: false,
			},
			Name:  domain + "_call",
			Title: strings.ToUpper(domain[:1]) + domain[1:] + " Call",
		})
	}
	return tools
}

type compactDiscoveryKey struct{}

// WithCompactDiscovery marks the request as compact discovery (X-Agent-Discovery: compact or lazy).
func WithCompactDiscovery(ctx context.Context, compact bool) context.Context {
	return context.WithValue(ctx, compactDiscoveryKey{}, compact)
}

func compactOf(ctx context.Context) bool { v, _ := ctx.Value(compactDiscoveryKey{}).(bool); return v }

// X-Agent-Discovery compact/lazy selects routers, and so does any declared profile.
func compactActive(ctx context.Context, p authority.Principal) bool {
	return compactOf(ctx) || (profileOf(ctx) != "" && !slices.Contains(seatpolicy.Default.NamedListing, p.Identity))
}

// DiscoveryCompact reports whether X-Agent-Discovery header values select compact discovery.
func DiscoveryCompact(values []string) bool {
	if len(values) != 1 {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(values[0]))
	return v == "compact" || v == "lazy"
}

// compactTools converts the caller's full granted listing into router wire objects. The structs
// marshal in wire field order at the transport, so the live bytes equal CompactRoutersJSON exactly.
func (s *Server) compactTools(ctx context.Context, p authority.Principal, profile string) []any {
	full := s.tools(ctx, p, profile)
	names := make([]string, 0, len(full))
	for _, t := range full {
		names = append(names, t.Name)
	}
	routers := compactRouterList(names)
	out := make([]any, len(routers))
	for i, r := range routers {
		out[i] = r
	}
	return out
}
