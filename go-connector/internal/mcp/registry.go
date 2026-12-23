package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

// NativeTool registers an implementation under its existing MCP name. Allow
// must enforce the tool's grant and active profile. Handle receives the current
// principal and must recheck it before protected side effects or data delivery.
type NativeTool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	Annotations map[string]bool
	Allow       func(authority.Principal, string) bool
	// Match optionally selects only the argument forms implemented in Go.
	Match func(json.RawMessage) bool
	// AuthorizeAs resolves argument-dependent aliases to their policy name.
	AuthorizeAs func(json.RawMessage) string
	// BatchSafe permits a matching read in a batch.
	BatchSafe bool
	// Unlisted keeps a callable alias out of tools/list so a client sees each
	// tool once under its canonical name.
	Unlisted bool
	Handle   func(context.Context, NativeCall) NativeResult
}

func (t NativeTool) matches(args json.RawMessage) bool {
	return t.Match == nil || t.Match(args)
}

type NativeCall struct {
	Arguments      json.RawMessage
	Principal      authority.Principal
	Profile        string
	ActionID       string
	Reauthenticate func() (authority.Principal, error)
}

type NativeResult struct {
	// ResultTool selects the canonical provenance marker for an alias.
	ResultTool     string
	Observation    map[string]any
	Text           *string
	StructuredText bool
	External       bool
	// LegacyRead keeps the existing public MCP marker and error envelope.
	LegacyRead bool
	Value      any
	Problem    *envelope.Envelope
	Message    string
}

type nativeRegistry struct {
	mu       sync.RWMutex
	handlers map[string]NativeTool
}

// RegisterNativeTool rejects collisions with prior registrations and built-in
// tools. A read module can supply Workspace read when no built-in Workspace service
// owns it.
func (s *Server) RegisterNativeTool(def NativeTool) error {
	var schema map[string]json.RawMessage
	if !toolName.MatchString(def.Name) || def.Allow == nil || def.Handle == nil ||
		json.Unmarshal(def.InputSchema, &schema) != nil || schema == nil ||
		(s.builtinName(def.Name) && (!s.replaceableBuiltin(def.Name))) {
		return errors.New("invalid native tool registration")
	}
	s.native.mu.Lock()
	defer s.native.mu.Unlock()
	if _, present := s.native.handlers[def.Name]; present {
		return errors.New("duplicate native tool registration")
	}
	if s.native.handlers == nil {
		s.native.handlers = make(map[string]NativeTool)
	}
	def.InputSchema = slices.Clone(def.InputSchema)
	def.Annotations = maps.Clone(def.Annotations)
	s.native.handlers[def.Name] = def
	return nil
}

func (s *Server) replaceableBuiltin(name string) bool {
	return name == receiptsTool
}

func (r *nativeRegistry) get(name string) (NativeTool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	def, ok := r.handlers[name]
	return def, ok
}

type requestToolsKey struct{}

type profileHintKey struct{}

func (s *Server) requestTools(ctx context.Context) map[string]NativeTool {
	defs, _ := ctx.Value(requestToolsKey{}).(map[string]NativeTool)
	return defs
}

// Known reports whether name is a tool this server registers, built in or
// declared for the current request.
func (s *Server) Known(ctx context.Context, name string) bool {
	_, ok := s.nativeTool(ctx, name)
	return ok || s.builtinName(name)
}

func (s *Server) nativeTool(ctx context.Context, name string) (NativeTool, bool) {
	def, ok := s.native.get(name)
	if ok || s.builtinName(name) {
		return def, ok
	}
	def, ok = s.requestTools(ctx)[name]
	return def, ok
}

func (s *Server) nativeTools(ctx context.Context, p authority.Principal, profile string) []tool {
	s.native.mu.RLock()
	defs := slices.Collect(maps.Values(s.native.handlers))
	for name, def := range s.requestTools(ctx) {
		if _, exists := s.native.handlers[name]; !exists && !s.builtinName(name) {
			defs = append(defs, def)
		}
	}
	s.native.mu.RUnlock()
	slices.SortFunc(defs, func(a, b NativeTool) int { return strings.Compare(a.Name, b.Name) })
	var tools []tool
	for _, def := range defs {
		if !def.Unlisted && def.Allow(p, profile) && s.permitsLocalTool(p, profile, def.Name) {
			tools = append(tools, tool{def.Name, def.Description, def.InputSchema, def.Annotations})
		}
	}
	return tools
}

func (s *Server) permitsLocalTool(principal authority.Principal, profile, name string) bool {
	if !s.EnforceLocalPolicy {
		return true
	}
	policy, err := s.policy.Current()
	if err != nil {
		return false
	}
	fresh, err := policy.ActivePrincipal(principal.Identity, principal.KeyID)
	return err == nil && policy.AllowsOperation(fresh, profile, name, "")
}
