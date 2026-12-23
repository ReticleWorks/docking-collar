package collar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/remotemcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/mcp"
)

type downstreamCallKey struct{}

// A service may have been contacted even when no usable response comes back.
// Never infer a successful read from a transport event or expose the upstream error.
func traceRead(ctx context.Context) (context.Context, *atomic.Bool) {
	started := new(atomic.Bool)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { started.Store(true) },
	}), started
}

func readFailure(id string, err error, started bool) mcp.NativeResult {
	if started || errors.Is(err, specengine.ErrUpstream) || errors.Is(err, specengine.ErrUnknown) {
		problem := envelope.New("UPSTREAM_READ_FAILED", envelope.Unknown, false, id)
		return mcp.NativeResult{Problem: &problem, Message: "The service read failed or its result was withheld. Check service availability and access."}
	}
	if errors.Is(err, specengine.ErrInput) {
		return invalidArguments(id)
	}
	return denied(id)
}

func authorized(ctx context.Context, actor, service string, write bool, route string) bool {
	call, ok := ctx.Value(downstreamCallKey{}).(mcp.NativeCall)
	if !ok {
		return false
	}
	current, err := call.Reauthenticate()
	return err == nil && current.Identity == actor && downstreamGrant(current, service, write, route)
}

func downstreamGrant(p authority.Principal, service string, write bool, route string) bool {
	return slices.Contains(p.Row.Services, service) && (!write || slices.Contains(p.Row.Tools, route))
}

func (a *application) credential(ctx context.Context, ref string) (string, error) {
	value, err := a.secrets.Read(ctx, ref)
	if err != nil || a.redact.RegisterOpaqueSecret(value) != nil {
		return "", specengine.ErrDenied
	}
	return value, nil
}

func (a *application) sanitize(_ context.Context, _ specengine.Intent, raw json.RawMessage) (json.RawMessage, error) {
	var value any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(&value); err != nil {
		return nil, specengine.ErrUpstream
	}
	clean, err := a.redact.Clean(value)
	if err != nil {
		return nil, specengine.ErrUpstream
	}
	return json.Marshal(clean)
}

type serviceAudit struct{ journal *audit.Local }

func serviceReceipt(intent specengine.Intent, request string) audit.Receipt {
	return audit.Receipt{ID: request, Actor: intent.Caller, Tool: intent.Route, Digest: intent.Digest}
}

func (a serviceAudit) Reserve(ctx context.Context, intent specengine.Intent, request, _ string) (bool, error) {
	return a.journal.Reserve(ctx, serviceReceipt(intent, request))
}

func (a serviceAudit) Finish(ctx context.Context, intent specengine.Intent, request string, outcome specengine.Outcome) error {
	return a.journal.Finish(context.WithoutCancel(ctx), serviceReceipt(intent, request), outcome)
}

func (a serviceAudit) Query(ctx context.Context, intent specengine.Intent, request string) (any, error) {
	r, ok, err := a.journal.Query(ctx, intent.Caller, request)
	if err != nil || !ok || r.Digest != intent.Digest {
		return nil, specengine.ErrDenied
	}
	return r, nil
}

func (a *application) registerHTTPServices(ctx context.Context) error {
	if len(a.config.HTTPServices) == 0 {
		return nil
	}
	journal, err := a.auditFor(a.config.AuditDir)
	if err != nil {
		return err
	}
	effects := serviceAudit{journal}
	deps := specengine.Dependencies{
		Guards: map[string]specengine.ProviderGuard{},
		Projectors: map[string]specengine.Projector{
			"verified": func(_ context.Context, _ specengine.Intent, value any) (any, error) { return value, nil },
		},
		Authorize: func(ctx context.Context, intent specengine.Intent) error {
			if intent.Effect != specengine.Read || intent.Approval != "" || !authorized(ctx, intent.Caller, intent.Provider, intent.Effect != specengine.Read, intent.Route) {
				return specengine.ErrDenied
			}
			return nil
		},
		Resolve: func(c specengine.Credential) (specengine.Credential, specengine.CredentialReader, bool) {
			if c.Binding != "" || !a.secrets.ValidRef(c.Ref) {
				return c, nil, false
			}
			return c, func(ctx context.Context, definition specengine.Credential, _ specengine.Intent) (string, error) {
				return a.credential(ctx, definition.Ref)
			}, true
		},
		ValidReference: a.secrets.ValidRef, Redact: a.sanitize, Effects: effects,
		Readbacks: map[string]specengine.Readback{},
	}
	catalogs := make([]specengine.Catalog, 0, len(a.config.HTTPServices))
	providers := map[string]string{}
	for _, file := range a.config.HTTPServices {
		raw, err := readConfigFile(file)
		if err != nil {
			return errors.New("HTTP service catalog unavailable")
		}
		catalog, err := specengine.DecodeCatalog(raw)
		if err != nil {
			return errors.New("invalid HTTP service catalog")
		}
		if catalog.Provider.AllowHTTP {
			origin, err := url.Parse(catalog.Provider.Origin)
			if err != nil || !loopback(origin.Hostname()) {
				return errors.New("plain HTTP services must use a loopback address")
			}
		}
		if deps.Guards[catalog.Provider.ID] == nil {
			deps.Guards[catalog.Provider.ID] = specengine.ProviderGuard(deps.Authorize)
		}
		for _, route := range catalog.Routes {
			if route.Effect != specengine.Read {
				return errors.New("standalone HTTP catalogs support only read operations")
			}
			providers[route.Name] = catalog.Provider.ID
			if route.Readback != "" {
				deps.Readbacks[route.Readback] = effects.Query
			}
		}
		catalogs = append(catalogs, catalog)
	}
	engine, err := specengine.Compile(catalogs, deps)
	if err != nil {
		return err
	}
	for _, name := range engine.Names() {
		tool, _ := engine.Tool(name)
		service := providers[tool.Canonical]
		readonly := tool.Effect == specengine.Read
		if err := a.server.RegisterNativeTool(mcp.NativeTool{
			Name: name, Description: tool.Description, InputSchema: tool.Schema,
			Unlisted:    name != tool.Canonical,
			AuthorizeAs: func(json.RawMessage) string { return tool.Canonical },
			Annotations: map[string]bool{"readOnlyHint": readonly, "openWorldHint": true, "destructiveHint": tool.Destructive},
			Allow: func(p authority.Principal, profile string) bool {
				return engine.PermitsAgentProfile(name, profileName(profile), p.Identity) &&
					downstreamGrant(p, service, !readonly, tool.Canonical)
			},
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
				ctx = context.WithValue(ctx, downstreamCallKey{}, call)
				ctx, started := traceRead(ctx)
				row := call.Principal.Identity
				result, err := engine.Invoke(ctx, name, specengine.Call{
					Caller: row, Profile: profileName(call.Profile), RequestID: call.ActionID, Arguments: call.Arguments,
				})
				if !readonly && errors.Is(err, specengine.ErrUnknown) {
					return unknown(call.ActionID)
				}
				p, currentErr := call.Reauthenticate()
				if err != nil || currentErr != nil || !reflect.DeepEqual(p, call.Principal) {
					if readonly {
						return readFailure(call.ActionID, err, started.Load())
					}
					return downstreamFailure(ctx, journal, row, call.ActionID, readonly)
				}
				if !readonly {
					return mcp.NativeResult{External: true, ResultTool: tool.Canonical,
						Value: map[string]any{"action_id": call.ActionID, "result": result}}
				}
				return mcp.NativeResult{External: true, ResultTool: tool.Canonical, Value: result}
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func downstreamFailure(ctx context.Context, journal *audit.Local, actor, actionID string, readonly bool) mcp.NativeResult {
	if !readonly {
		if _, exists, err := journal.Query(context.WithoutCancel(ctx), actor, actionID); exists || err != nil {
			return unknown(actionID)
		}
	}
	return denied(actionID)
}

func (a *application) registerMCPServices(ctx context.Context) error {
	if len(a.config.MCPServices) == 0 {
		return nil
	}
	declarations := make(map[string]remotemcp.Declaration)
	references := make(map[string]string)
	for _, service := range a.config.MCPServices {
		u, err := url.Parse(service.URL)
		if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" ||
			u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname()) && service.TokenRef == "") ||
			u.Path == "" || len(service.Tools) == 0 {
			return errors.New("invalid remote MCP service")
		}
		if _, exists := declarations[service.Name]; exists {
			return errors.New("duplicate remote MCP service")
		}
		decl := remotemcp.Declaration{Scope: service.Name, Origin: u.Scheme + "://" + u.Host,
			Path: u.EscapedPath(), AllowHTTP: u.Scheme == "http", Tools: service.Tools}
		if service.TokenRef != "" {
			if !a.secrets.ValidRef(service.TokenRef) {
				return errors.New("invalid remote MCP credential reference")
			}
			decl.CredentialID, decl.CredentialVersion = service.Name, "local"
			references[service.Name] = service.TokenRef
		}
		for name, rule := range decl.Tools {
			if rule.Effect == "" {
				rule.Effect = specengine.Read
			}
			if rule.Class == "" {
				rule.Class = "read"
			}
			decl.Tools[name] = rule
		}
		decl, err = remotemcp.CompileReadDeclaration(decl)
		if err != nil {
			return err
		}
		declarations[service.Name] = decl
	}
	proxy, err := remotemcp.New(remotemcp.Config{
		Timeout: 15 * time.Second, DiscoveryTTL: 20 * time.Second,
		BodyLimit: 2 << 20, PageLimit: 8, CacheEntries: 128,
	}, remotemcp.Dependencies{
		Current: func(ctx context.Context, actor, profile, name string) (remotemcp.Subject, remotemcp.Declaration, error) {
			policy, _, allowed := a.admitted(actor, name)
			decl, known := declarations[name]
			if !allowed || !known || !authorized(ctx, actor, name, false, "") {
				return remotemcp.Subject{}, remotemcp.Declaration{}, specengine.ErrDenied
			}
			return remotemcp.Subject{Row: actor, Profile: profile, Epoch: policy.Revision + ":" + policy.StoreHash}, decl, nil
		},
		Credential: func(ctx context.Context, _ remotemcp.Subject, d remotemcp.Declaration) (remotemcp.Credentials, error) {
			value, err := a.credential(ctx, references[d.Scope])
			return remotemcp.Credentials{Bearer: value}, err
		},
		RegisterSecrets: func(_ context.Context, _ remotemcp.Subject, values []string) error {
			for _, value := range values {
				if err := a.redact.RegisterOpaqueSecret(value); err != nil {
					return err
				}
			}
			return nil
		},
		Authorize: func(ctx context.Context, i specengine.Intent) error {
			if !authorized(ctx, i.Caller, i.Provider, false, i.Route) {
				return specengine.ErrDenied
			}
			return nil
		},
		Redact: a.sanitize,
	})
	if err != nil {
		return err
	}
	for scope, decl := range declarations {
		for upstream, rule := range decl.Tools {
			name := "svc_" + scope + "_" + upstream
			if err := a.server.RegisterNativeTool(mcp.NativeTool{
				Name: name, InputSchema: rule.InputSchema, Description: rule.Description,
				Annotations: map[string]bool{"readOnlyHint": true, "openWorldHint": true},
				Allow: func(p authority.Principal, _ string) bool {
					return slices.Contains(p.Row.Services, scope)
				},
				Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
					ctx = context.WithValue(ctx, downstreamCallKey{}, call)
					ctx, started := traceRead(ctx)
					result, err := proxy.Call(ctx, name, specengine.Call{Caller: call.Principal.Identity,
						Profile: profileName(call.Profile), Arguments: call.Arguments, RequestID: call.ActionID})
					p, currentErr := call.Reauthenticate()
					if err != nil || currentErr != nil || !reflect.DeepEqual(p, call.Principal) {
						return readFailure(call.ActionID, err, started.Load())
					}
					return mcp.NativeResult{Text: &result, ResultTool: name}
				},
			}); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func profileName(profile string) string {
	if profile == "" {
		return "full"
	}
	return profile
}
