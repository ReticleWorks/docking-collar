// Package remotemcp proxies the declared read tools
// over MCP Streamable HTTP. The remote catalog never grants authority.
package remotemcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/secrets"
)

type Subject struct {
	Row     string
	Profile string
	Epoch   string
}

type Rule struct {
	Effect specengine.Effect `json:"effect"`
	Class  string            `json:"classification"`
	// Resources maps a classified resource kind to a required argument name.
	Resources   map[string]string `json:"resources,omitempty"`
	Approval    string            `json:"approval,omitempty"`
	Readback    string            `json:"readback,omitempty"`
	InputSchema json.RawMessage   `json:"input_schema,omitempty"`
	Description string            `json:"description,omitempty"`
	schema      *specengine.Schema
}

type Declaration struct {
	Scope             string // an admitted lower-case service name
	Origin            string
	Path              string
	AllowHTTP         bool
	CredentialID      string // references declared credentials or a signed-grant issuer
	CredentialVersion string // version from the credential authority, never the secret value

	Tools           map[string]Rule
	ExpiresAt       time.Time
	TrialGeneration string
}

type Credentials struct {
	Bearer  string
	Secrets []string // released credential fields and minted values for the redactor
}

type Dependencies struct {
	// Current must read the authoritative row and policy epoch, including grant
	// expiry. The expected subject and declaration are checked again at use.
	Current         func(context.Context, string, string, string) (Subject, Declaration, error)
	Credential      func(context.Context, Subject, Declaration) (Credentials, error)
	IsReference     func(string) bool
	RegisterSecrets func(context.Context, Subject, []string) error
	Authorize       specengine.Authorize
	Redact          specengine.Redact
	Effects         specengine.Effects
	Transport       func(scope string) http.RoundTripper
}

type Config struct {
	Timeout      time.Duration
	DiscoveryTTL time.Duration
	BodyLimit    int64
	PageLimit    int
	CacheEntries int
}

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type cacheKey struct{ row, epoch, fingerprint string }
type cacheEntry struct {
	expires time.Time
	tools   []Tool
	bytes   int
}
type Proxy struct {
	cfg        Config
	deps       Dependencies
	mu         sync.Mutex
	cache      map[cacheKey]cacheEntry
	cacheBytes int
}

var (
	serviceName = regexp.MustCompile(`^[a-z][a-z0-9]{1,39}$`)
	toolName    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
)

func New(cfg Config, deps Dependencies) (*Proxy, error) {
	if cfg.Timeout <= 0 || cfg.Timeout > time.Minute || cfg.DiscoveryTTL <= 0 || cfg.DiscoveryTTL > 5*time.Minute ||
		cfg.BodyLimit <= 0 || cfg.BodyLimit > 8<<20 || cfg.PageLimit < 1 || cfg.PageLimit > 32 ||
		cfg.CacheEntries < 1 || cfg.CacheEntries > 4096 ||
		deps.Current == nil || deps.Authorize == nil || deps.Redact == nil {
		return nil, errors.New("invalid remote MCP proxy configuration")
	}
	if deps.IsReference == nil {
		deps.IsReference = secrets.ReferenceLike
	}
	return &Proxy{cfg: cfg, deps: deps, cache: make(map[cacheKey]cacheEntry)}, nil
}

// CompileReadDeclaration validates a standalone service declaration before
// registration and compiles the schemas enforced at the forwarding boundary.
func CompileReadDeclaration(d Declaration) (Declaration, error) {
	if !serviceName.MatchString(d.Scope) || len(d.Tools) == 0 || len(d.Tools) > 400 {
		return Declaration{}, errors.New("invalid remote MCP service name or tool count")
	}
	tools := make(map[string]Rule, len(d.Tools))
	for name, rule := range d.Tools {
		if !toolName.MatchString(name) || rule.Effect != specengine.Read || rule.Class == "" || len(rule.Class) > 80 ||
			rule.Approval != "" || rule.Readback != "" {
			return Declaration{}, errors.New("invalid remote MCP read tool declaration")
		}
		if err := rule.compileSchema(); err != nil {
			return Declaration{}, err
		}
		tools[name] = rule
	}
	d.Tools = tools
	return d, nil
}

func (r *Rule) compileSchema() error {
	schema, err := specengine.CompileInputSchema(r.InputSchema)
	if err != nil {
		return errors.New("remote MCP declarations require a closed bounded input schema")
	}
	for kind, arg := range r.Resources {
		if kind == "" || kind == "service" || kind == "classification" ||
			schema.Properties[arg].Type != "string" || !slices.Contains(schema.Required, arg) {
			return errors.New("unresolved remote MCP tool resource")
		}
	}
	r.schema = &schema
	return nil
}

func (p *Proxy) current(ctx context.Context, caller, profile, scope string) (Subject, Declaration, cacheKey, error) {
	subject, declaration, err := p.deps.Current(ctx, caller, profile, scope)
	if err != nil {
		return Subject{}, Declaration{}, cacheKey{}, specengine.Refused(err)
	}
	if subject.Row == "" || subject.Row != caller || subject.Profile != profile || subject.Epoch == "" ||
		declaration.Scope != scope || !serviceName.MatchString(scope) || len(declaration.Tools) == 0 ||
		!declaration.ExpiresAt.IsZero() && !time.Now().Before(declaration.ExpiresAt) ||
		len(declaration.Tools) > 400 || declaration.Path == "" ||
		declaration.CredentialID != "" && (p.deps.Credential == nil || p.deps.RegisterSecrets == nil ||
			declaration.CredentialVersion == "" ||
			declaration.AllowHTTP) {
		return Subject{}, Declaration{}, cacheKey{}, specengine.ErrDenied
	}
	for name, rule := range declaration.Tools {
		if !toolName.MatchString(name) || rule.Class == "" || len(rule.Class) > 80 ||
			(rule.Effect != specengine.Read &&
				(rule.Effect != specengine.WriteIdempotent && rule.Effect != specengine.WriteSideEffect ||
					rule.Approval == "" || rule.Readback == "" || p.deps.Effects == nil)) {
			return Subject{}, Declaration{}, cacheKey{}, specengine.ErrDenied
		}
	}
	fingerprint, err := specengine.IntentDigest(subject.Profile, declaration)
	if err != nil {
		return Subject{}, Declaration{}, cacheKey{}, specengine.ErrDenied
	}
	return subject, declaration, cacheKey{subject.Row, subject.Epoch, fingerprint}, nil
}

func headerValue(value string) bool {
	return value != "" && len(value) <= 8192 && !strings.ContainsFunc(value, func(r rune) bool { return r < 32 || r == 127 })
}

func (p *Proxy) stillCurrent(ctx context.Context, subject Subject, scope string, key cacheKey) bool {
	_, _, current, err := p.current(ctx, subject.Row, subject.Profile, scope)
	return err == nil && current == key
}

func (p *Proxy) session(ctx context.Context, subject Subject, declaration Declaration, key cacheKey) (*session, error) {
	var transport http.RoundTripper
	if p.deps.Transport != nil {
		transport = p.deps.Transport(declaration.Scope)
	}
	endpoint, err := specengine.NewEndpoint(declaration.Origin, transport, declaration.AllowHTTP)
	if err != nil {
		return nil, specengine.ErrDenied
	}
	headers := make(http.Header)
	s := &session{endpoint: endpoint, path: declaration.Path, headers: headers, limit: p.cfg.BodyLimit}
	if declaration.CredentialID != "" {
		values, err := p.deps.Credential(ctx, subject, declaration)
		if err != nil {
			if reason := specengine.DenialReason(err); reason != "" {
				return nil, specengine.Denied(reason)
			}
			return nil, specengine.Denied(specengine.ReasonCredentialUnavailable)
		}
		if !headerValue(values.Bearer) || p.deps.IsReference(values.Bearer) || len(values.Secrets) > 16 {
			return nil, specengine.Denied(specengine.ReasonCredentialUnavailable)
		}
		s.secret = values.Bearer
		s.secrets = append(slices.Clone(values.Secrets), values.Bearer)
		if p.deps.RegisterSecrets(ctx, subject, s.secrets) != nil {
			return nil, specengine.ErrDenied
		}
		headers.Set("Authorization", "Bearer "+values.Bearer)
	}
	if !p.stillCurrent(ctx, subject, declaration.Scope, key) {
		return nil, specengine.ErrDenied
	}
	if err := s.initialize(ctx); err != nil {
		s.close(ctx)
		return nil, err
	}
	return s, nil
}

func (p *Proxy) List(ctx context.Context, caller, profile, scope string) ([]Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	subject, declaration, key, err := p.current(ctx, caller, profile, scope)
	if err != nil {
		return nil, err
	}
	if !declaration.ExpiresAt.IsZero() {
		ctx, cancelTrial := context.WithDeadline(ctx, declaration.ExpiresAt)
		defer cancelTrial()
		return p.listDeclared(ctx, subject, declaration, key)
	}
	return p.listDeclared(ctx, subject, declaration, key)
}

func (p *Proxy) listDeclared(ctx context.Context, subject Subject, declaration Declaration, key cacheKey) ([]Tool, error) {
	intents := make(map[string]specengine.Intent)
	for upstream, rule := range declaration.Tools {
		intent, err := classify(subject, declaration, upstream, rule, nil)
		if err == nil && p.deps.Authorize(ctx, intent) == nil {
			intents[upstream] = intent
		}
	}
	if len(intents) == 0 {
		return nil, specengine.ErrDenied
	}
	return p.list(ctx, subject, declaration, key, intents)
}

func (p *Proxy) list(ctx context.Context, subject Subject, declaration Declaration, key cacheKey, intents map[string]specengine.Intent) ([]Tool, error) {
	p.mu.Lock()
	cached := p.cache[key]
	p.mu.Unlock()
	if !cached.expires.After(time.Now()) {
		s, err := p.session(ctx, subject, declaration, key)
		if err != nil {
			return nil, err
		}
		defer s.close(ctx)
		cached.tools, err = s.list(ctx, p.cfg.PageLimit, declaration.Tools)
		if err != nil {
			return nil, err
		}
		cached.expires = time.Now().Add(p.cfg.DiscoveryTTL)
		if !p.stillCurrent(ctx, subject, declaration.Scope, key) {
			return nil, specengine.ErrDenied
		}
		p.remember(key, cached)
	}
	var tools []Tool
	for _, tool := range cached.tools {
		intent, ok := intents[tool.Name]
		if !ok || p.deps.Authorize(ctx, intent) != nil {
			continue
		}
		name := externalName(declaration.Scope, tool.Name)
		raw, err := specengine.RedactResult(ctx, p.deps.Redact, intent, tool, "", p.cfg.BodyLimit)
		if err != nil {
			return nil, err
		}
		var filtered Tool
		if json.Unmarshal(raw, &filtered) != nil || !object(filtered.InputSchema) {
			return nil, specengine.ErrUpstream
		}
		filtered.Name = name
		tools = append(tools, filtered)
	}
	if !p.stillCurrent(ctx, subject, declaration.Scope, key) {
		return nil, specengine.ErrDenied
	}
	return tools, nil
}

func (p *Proxy) remember(key cacheKey, entry cacheEntry) {
	for _, tool := range entry.tools {
		entry.bytes += len(tool.Name) + len(tool.Description) + len(tool.InputSchema)
	}
	const maxCache = 16 << 20
	if entry.bytes > maxCache/4 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cacheBytes -= p.cache[key].bytes
	delete(p.cache, key)
	for old, cached := range p.cache {
		if len(p.cache) < p.cfg.CacheEntries && p.cacheBytes+entry.bytes <= maxCache {
			break
		}
		delete(p.cache, old)
		p.cacheBytes -= cached.bytes
	}
	p.cache[key] = entry
	p.cacheBytes += entry.bytes
}

func externalName(scope, upstream string) string {
	return "svc_" + scope + "_" + upstream
}

func split(name string) (scope, upstream string, ok bool) {
	suffix, ok := strings.CutPrefix(name, "svc_")
	if !ok {
		return "", "", false
	}
	scope, upstream, ok = strings.Cut(suffix, "_")
	return scope, upstream, ok && serviceName.MatchString(scope) && toolName.MatchString(upstream)
}

func classify(subject Subject, declaration Declaration, upstream string, rule Rule, args map[string]any) (specengine.Intent, error) {
	resources := map[string]any{"classification": rule.Class, "service": declaration.Scope}
	if args != nil {
		if rule.schema != nil && !rule.schema.ValidateObject(args) {
			return specengine.Intent{}, specengine.ErrInput
		}
		for kind, arg := range rule.Resources {
			value, ok := args[arg].(string)
			if !ok || strings.TrimSpace(value) == "" || len(value) > 4096 {
				return specengine.Intent{}, specengine.ErrInput
			}
			resources[kind] = value
		}
	}
	name := externalName(declaration.Scope, upstream)
	digest, err := specengine.IntentDigest(subject.Row, subject.Profile, subject.Epoch, name, rule.Approval, resources, args)
	return specengine.Intent{Caller: subject.Row, Profile: subject.Profile, Route: name, Provider: declaration.Scope,
		Operation: upstream, Effect: rule.Effect, Approval: rule.Approval, Digest: digest, Resources: resources, Arguments: args}, err
}

func (p *Proxy) Call(ctx context.Context, name string, call specengine.Call) (string, error) {
	scope, upstream, ok := split(name)
	if !ok {
		return "", specengine.ErrDenied
	}
	timeout := p.cfg.Timeout
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	subject, declaration, key, err := p.current(ctx, call.Caller, call.Profile, scope)
	if err != nil {
		return "", err
	}
	if !declaration.ExpiresAt.IsZero() {
		var cancelTrial context.CancelFunc
		ctx, cancelTrial = context.WithDeadline(ctx, declaration.ExpiresAt)
		defer cancelTrial()
	}
	rule, ok := declaration.Tools[upstream]
	if !ok || int64(len(call.Arguments)) > p.cfg.BodyLimit || !object(call.Arguments) || !specengine.UniqueJSON(call.Arguments) {
		return "", specengine.ErrDenied
	}
	value, err := specengine.DecodeJSON(call.Arguments)
	if err != nil {
		return "", specengine.ErrInput
	}
	intent, err := classify(subject, declaration, upstream, rule, value.(map[string]any))
	if err != nil {
		return "", err
	}
	if err := p.deps.Authorize(ctx, intent); err != nil {
		return "", specengine.Refused(err)
	}
	visible, err := p.list(ctx, subject, declaration, key, map[string]specengine.Intent{upstream: intent})
	if reason := specengine.DenialReason(err); reason != "" {
		return "", specengine.Denied(reason)
	}
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(visible, func(tool Tool) bool { return tool.Name == intent.Route }) {
		return "", specengine.ErrDenied
	}
	s, err := p.session(ctx, subject, declaration, key)
	if err != nil {
		return "", err
	}
	defer s.close(ctx)
	return p.invoke(ctx, subject, declaration, key, rule, intent, call.RequestID, s.secret, func() (map[string]any, error) {
		return s.call(ctx, upstream, intent.Arguments)
	})
}

func (p *Proxy) invoke(ctx context.Context, subject Subject, declaration Declaration, key cacheKey, rule Rule,
	intent specengine.Intent, requestID, credential string, dispatch func() (map[string]any, error)) (string, error) {
	if !p.stillCurrent(ctx, subject, declaration.Scope, key) || p.deps.Authorize(ctx, intent) != nil {
		return "", specengine.ErrDenied
	}
	write := rule.Effect != specengine.Read
	if write {
		if !specengine.SafeSegment(requestID) || len(requestID) > 160 {
			return "", specengine.ErrInput
		}
		ready, err := p.deps.Effects.Reserve(ctx, intent, requestID, rule.Readback)
		if err != nil || !ready {
			return "", specengine.ErrUnknown
		}
	}
	result, err := dispatch()
	if write {
		outcome := specengine.Observed
		if err != nil {
			outcome = specengine.Unknown
		}
		finalCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		if p.deps.Effects.Finish(finalCtx, intent, requestID, outcome) != nil || outcome == specengine.Unknown {
			return "", specengine.ErrUnknown
		}
	}
	if err != nil {
		return "", err
	}
	if !p.stillCurrent(ctx, subject, declaration.Scope, key) || p.deps.Authorize(ctx, intent) != nil {
		return "", specengine.ErrDenied
	}
	raw, err := specengine.RedactResult(ctx, p.deps.Redact, intent, result, credential, p.cfg.BodyLimit)
	if err != nil {
		return "", err
	}
	return specengine.Frame(intent.Route, raw), nil
}

func object(raw []byte) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '{' && json.Valid(raw)
}
