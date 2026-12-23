package specengine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/secrets"
)

type Engine struct {
	deps   Dependencies
	routes map[string]*route
}

type provider struct {
	spec       ProviderSpec
	endpoint   Endpoint
	credential CredentialReader
	guard      ProviderGuard
	budget     budget
}

type route struct {
	spec      RouteSpec
	provider  *provider
	project   Projector
	encode    Encoder
	readback  Readback
	procedure Procedure
}

type budget struct {
	mu     sync.Mutex
	minute time.Time
	calls  int
}

// refund returns a request the provider never received (a reservation the
// journal refused), so a refused call does not spend the shared budget.
func (b *budget) refund() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.calls > 0 {
		b.calls--
	}
}

func (b *budget) take(limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if now.Sub(b.minute) >= time.Minute {
		b.minute, b.calls = now, 0
	}
	if b.calls >= limit {
		return false
	}
	b.calls++
	return true
}

// Compile freezes the definitions and resolves all provider dependencies before
// any route becomes visible. The caller must pass the current policy adapters.
func Compile(catalogs []Catalog, deps Dependencies) (*Engine, error) {
	if deps.Authorize == nil || deps.Redact == nil || len(catalogs) == 0 {
		return nil, errors.New("engine requires authority, redaction and catalogs")
	}
	if deps.IsReference == nil {
		deps.IsReference = secrets.ReferenceLike
	}
	e := &Engine{deps: deps, routes: make(map[string]*route)}
	providers := make(map[string]bool)
	for _, original := range catalogs {
		data, err := json.Marshal(original)
		if err != nil {
			return nil, errors.New("invalid catalog encoding")
		}
		catalog, err := DecodeCatalog(data)
		if err != nil {
			return nil, err
		}
		spec := catalog.Provider
		guard := deps.Guards[spec.ID]
		if !namePattern.MatchString(spec.ID) || providers[spec.ID] || guard == nil ||
			!spec.Bounds.valid() || len(catalog.Routes) == 0 ||
			spec.Local && (spec.Origin != "" || spec.Public || spec.Credential != nil || spec.AllowHTTP || spec.RequireTransport || spec.ReadPOST || len(spec.StaticHeaders) != 0) ||
			!spec.Local && spec.Public == (spec.Credential != nil) {
			return nil, errors.New("unresolved or unbounded provider")
		}
		providers[spec.ID] = true
		p := &provider{spec: spec, guard: guard}
		if spec.Credential != nil {
			if spec.AllowHTTP || deps.Resolve == nil || !callerPattern.MatchString(spec.Credential.Caller) ||
				(spec.Credential.Ref == "") == (spec.Credential.Binding == "") ||
				!validCredentialRef(spec.Credential.Ref, deps.ValidReference) ||
				(spec.Credential.Binding != "" && !namePattern.MatchString(spec.Credential.Binding)) ||
				!slices.Contains([]string{"Authorization", "X-Api-Key"}, spec.CredentialHeader) ||
				!slices.Contains([]string{"", "Bearer "}, spec.CredentialPrefix) {
				return nil, catalogError(spec.ID, errors.New("invalid credential binding"))
			}
			resolved, read, ok := deps.Resolve(*spec.Credential)
			if !ok || read == nil || resolved.Caller != spec.Credential.Caller || resolved.Binding != spec.Credential.Binding ||
				!validCredentialRef(resolved.Ref, deps.ValidReference) || (spec.Credential.Ref != "" && resolved.Ref != spec.Credential.Ref) {
				return nil, catalogError(spec.ID, errors.New("unresolved credential declaration"))
			}
			p.credential = read
			p.spec.Credential = &resolved
		}
		for name, value := range spec.StaticHeaders {
			if !slices.Contains([]string{"Accept", "X-Github-Api-Version"}, name) || !safeHeader(value) {
				return nil, catalogError(spec.ID, errors.New("invalid fixed provider header"))
			}
		}
		var transport http.RoundTripper
		if deps.Transport != nil {
			transport = deps.Transport(spec.ID)
		}
		if spec.RequireTransport && transport == nil {
			return nil, catalogError(spec.ID, errors.New("provider requires a managed transport"))
		}
		if !spec.Local {
			p.endpoint, err = NewEndpoint(spec.Origin, transport, spec.AllowHTTP)
			if err != nil {
				return nil, catalogError(spec.ID, err)
			}
		}
		for _, routeSpec := range catalog.Routes {
			if err := routeSpec.validate(spec, deps); err != nil {
				return nil, catalogError(routeSpec.Name, err)
			}
			r := &route{
				spec: routeSpec, provider: p, project: deps.Projectors[routeSpec.Projector],
				encode: deps.Encoders[routeSpec.Encoder], readback: deps.Readbacks[routeSpec.Readback],
				procedure: deps.Procedures[routeSpec.Procedure],
			}
			for _, name := range append([]string{routeSpec.Name}, routeSpec.Aliases...) {
				if !namePattern.MatchString(name) || e.routes[name] != nil {
					return nil, catalogError(name, errors.New("invalid or duplicate route name"))
				}
				e.routes[name] = r
			}
		}
	}
	return e, nil
}

func validCredentialRef(ref string, valid func(string) bool) bool {
	return ref == "" || valid != nil && valid(ref)
}

func safeHeader(value string) bool {
	return value != "" && !strings.ContainsFunc(value, unicode.IsControl)
}

type Tool struct {
	Name        string
	Canonical   string
	Description string
	Effect      Effect
	Schema      json.RawMessage
	Grant       string
	Repeat      string
	Destructive bool
}

func (e *Engine) Names() []string { return slices.Sorted(maps.Keys(e.routes)) }

func (e *Engine) PermitsProfile(name, profile string) bool {
	r := e.routes[name]
	return r != nil && slices.Contains(r.spec.Profiles, profile)
}

func (e *Engine) PermitsAgentProfile(name, profile, caller string) bool {
	r := e.routes[name]
	if r == nil {
		return false
	}
	if profile != "full" && e.deps.PermitProfile != nil && slices.Contains(r.spec.Profiles, "full") {
		return e.deps.PermitProfile(profile, r.spec.Name, caller)
	}
	return e.PermitsProfile(name, profile)
}

func (e *Engine) Tool(name string) (Tool, bool) {
	r := e.routes[name]
	if r == nil {
		return Tool{}, false
	}
	raw, _ := json.Marshal(r.spec.Schema)
	return Tool{
		Name: name, Canonical: r.spec.Name, Description: r.spec.Description,
		Effect: r.spec.Effect, Schema: raw, Grant: r.spec.Grant, Repeat: r.spec.Repeat, Destructive: r.spec.Destructive,
	}, true
}

func (e *Engine) Invoke(ctx context.Context, name string, call Call) (json.RawMessage, error) {
	r := e.routes[name]
	if r == nil || call.Caller == "" {
		return nil, ErrDenied
	}
	if !e.PermitsAgentProfile(name, call.Profile, call.Caller) {
		return nil, Denied(ReasonProfileHidden)
	}
	ctx, cancel := context.WithTimeout(ctx, r.provider.spec.Bounds.timeout())
	defer cancel()

	intent, err := r.intent(call)
	if err != nil {
		return nil, err
	}
	if err = e.deps.Authorize(ctx, intent); err != nil {
		return nil, grantRefused(err)
	}
	if err = r.provider.guard(ctx, intent); err != nil {
		return nil, grantRefused(err)
	}
	if r.procedure != nil {
		return e.invokeProcedure(ctx, r, intent, call.RequestID)
	}
	paths, err := r.paths(intent.Arguments)
	if err != nil {
		return nil, err
	}
	query, headers, body, err := r.request(ctx, intent)
	if err != nil {
		return nil, err
	}
	var secret string
	if p := r.provider; p.credential != nil {
		secret, err = p.credential(ctx, *p.spec.Credential, intent)
		var unavailable *Unavailable
		if errors.As(err, &unavailable) {
			// A named missing sign-in or backend keeps its fixed reason.
			return nil, unavailable
		}
		if err != nil || !safeHeader(secret) || e.deps.IsReference(secret) {
			if reason := DenialReason(err); reason != "" {
				return nil, Denied(reason)
			}
			return nil, Denied(ReasonCredentialUnavailable)
		}
		headers.Set(p.spec.CredentialHeader, p.spec.CredentialPrefix+secret)
	}
	write := r.spec.Effect != Read
	if write && (call.RequestID == "" || !SafeSegment(call.RequestID) || len(call.RequestID) > 160) {
		return nil, ErrInput
	}
	// Authority is checked again before the provider-wide budget is
	// charged: a refused call must never drain the per-minute budget every
	// row shares.
	if err = e.deps.Authorize(ctx, intent); err != nil {
		return nil, grantRefused(err)
	}
	if !r.provider.budget.take(r.provider.spec.Bounds.RequestsPerMinute) {
		return nil, ErrRate
	}
	finished := !write
	if write {
		proceed, err := e.deps.Effects.Reserve(ctx, intent, call.RequestID, r.spec.Readback)
		if err != nil || !proceed {
			r.provider.budget.refund()
			return nil, ErrUnknown
		}
		// A panic in the exchange must still close the reservation, as
		// UNKNOWN, or the journal drain waits on it forever.
		defer func() {
			if recovered := recover(); recovered != nil {
				if !finished {
					finalCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
					_ = e.deps.Effects.Finish(finalCtx, intent, call.RequestID, Unknown)
					stop()
				}
				panic(recovered)
			}
		}()
	}
	value, err := e.exchange(ctx, r, intent, paths, query, headers, body, secret)
	if write {
		finished = true
		outcome := Observed
		if err != nil {
			outcome = Unknown
		}
		finalCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		if e.deps.Effects.Finish(finalCtx, intent, call.RequestID, outcome) != nil || outcome == Unknown {
			return nil, ErrUnknown
		}
	}
	if err != nil {
		return nil, ErrUpstream
	}
	if err := e.deps.Authorize(ctx, intent); err != nil || !write && r.provider.guard(ctx, intent) != nil {
		return nil, ErrDenied
	}
	return RedactResult(ctx, e.deps.Redact, intent, value, secret, r.provider.spec.Bounds.ResponseBytes)
}

func (r *route) intent(call Call) (Intent, error) {
	if len(call.Arguments) > r.provider.spec.Bounds.RequestBytes || !UniqueJSON(call.Arguments) {
		return Intent{}, ErrInput
	}
	value, err := DecodeJSON(call.Arguments)
	if err != nil || !r.spec.Schema.accepts(value) {
		return Intent{}, ErrInput
	}
	args := value.(map[string]any)
	for key, child := range r.spec.Schema.Properties {
		if _, ok := args[key]; !ok && len(child.Default) > 0 {
			args[key], _ = DecodeJSON(child.Default)
		}
	}
	resources := mapped(r.spec.Resources, args)
	digest, err := IntentDigest(call.Caller, call.Profile, r.spec.Provider, r.spec.Operation, r.spec.Approval, resources, args)
	if err != nil {
		return Intent{}, ErrInput
	}
	return Intent{
		Caller: call.Caller, Profile: call.Profile, Route: r.spec.Name, Provider: r.spec.Provider,
		Operation: r.spec.Operation, Effect: r.spec.Effect, Approval: r.spec.Approval, Digest: digest,
		Resources: resources, Arguments: args, Grant: r.spec.Grant, Procedure: r.spec.Procedure,
	}, nil
}

// IntentDigest hashes a deterministic JSON encoding. Field boundaries and
// types are part of the approval, so concatenation and alias tricks cannot
// substitute a target or payload.
func IntentDigest(parts ...any) (string, error) {
	raw, err := json.Marshal(parts)
	if err != nil {
		return "", ErrInput
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func mapped(mapping map[string]string, args map[string]any) map[string]any {
	out := make(map[string]any, len(mapping))
	for target, source := range mapping {
		if value, ok := args[source]; ok && value != nil {
			out[target] = value
		}
	}
	return out
}

func (r *route) paths(args map[string]any) ([]string, error) {
	values := []any{nil}
	if rule := r.spec.Fanout; rule != nil {
		switch source := args[rule.Source].(type) {
		case []any:
			values = source
		case string:
			if !rule.CSV {
				return nil, ErrInput
			}
			values = nil
			for _, part := range strings.Split(source, ",") {
				if part = strings.TrimSpace(part); part != "" {
					values = append(values, part)
				}
			}
		default:
			return nil, ErrInput
		}
		if len(values) == 0 || len(values) > rule.MaxItems {
			return nil, ErrInput
		}
	}
	paths := make([]string, 0, len(values))
	for _, element := range values {
		pieces := strings.Split(r.spec.Path, "/")
		for i, piece := range pieces {
			if match := placeholder.FindStringSubmatch(piece); match != nil {
				value, _ := args[match[1]].(string)
				if r.spec.Fanout != nil && match[1] == r.spec.Fanout.Parameter {
					value, _ = element.(string)
				}
				if !SafeSegment(value) {
					return nil, ErrInput
				}
				pieces[i] = value
			}
		}
		paths = append(paths, strings.Join(pieces, "/"))
	}
	return paths, nil
}

func (r *route) request(ctx context.Context, intent Intent) (url.Values, http.Header, []byte, error) {
	args := intent.Arguments
	query := make(url.Values)
	queryFields, bodyFields := mapped(r.spec.Query, args), mapped(r.spec.Body, args)
	if r.encode != nil && r.encode(ctx, intent, queryFields, bodyFields) != nil {
		return nil, nil, nil, ErrInput
	}
	for key, value := range queryFields {
		switch v := value.(type) {
		case string, json.Number, bool:
			query.Set(key, fmt.Sprint(v))
		case []any:
			strs := make([]string, len(v))
			for i, item := range v {
				str, ok := item.(string)
				if !ok {
					return nil, nil, nil, ErrInput
				}
				strs[i] = str
			}
			query.Set(key, strings.Join(strs, ","))
		default:
			return nil, nil, nil, ErrInput
		}
	}
	headers := make(http.Header)
	headers.Set("Accept", "application/json")
	for key, value := range r.provider.spec.StaticHeaders {
		headers.Set(key, value)
	}
	for key, value := range mapped(r.spec.Headers, args) {
		str, ok := value.(string)
		if !ok || !safeHeader(str) {
			return nil, nil, nil, ErrInput
		}
		headers.Set(key, str)
	}

	var raw []byte
	if r.spec.RawBody != "" {
		content, ok := args[r.spec.RawBody].(string)
		if !ok || len(content) > r.provider.spec.Bounds.RequestBytes {
			return nil, nil, nil, ErrInput
		}
		raw = []byte(content)
		headers.Set("Content-Type", "application/octet-stream")
	} else if r.spec.GraphQL != "" || r.spec.BodyRoot != "" || len(r.spec.Body) > 0 {
		body := bodyFields
		if r.spec.GraphQL != "" {
			body = map[string]any{"query": r.spec.GraphQL, "variables": bodyFields}
		} else if r.spec.BodyRoot != "" {
			body = map[string]any{r.spec.BodyRoot: bodyFields}
		}
		raw, _ = json.Marshal(body)
		if len(raw) > r.provider.spec.Bounds.RequestBytes {
			return nil, nil, nil, ErrInput
		}
		headers.Set("Content-Type", "application/json")
	}
	return query, headers, raw, nil
}

func (e *Engine) exchange(ctx context.Context, r *route, intent Intent, paths []string, query url.Values, headers http.Header, body []byte, secret string) (any, error) {
	results := make([]any, 0, len(paths))
	var total int64
	for i, pathname := range paths {
		if i > 0 {
			if e.deps.Authorize(ctx, intent) != nil {
				return nil, ErrDenied
			}
			if !r.provider.budget.take(r.provider.spec.Bounds.RequestsPerMinute) {
				return nil, ErrRate
			}
		}
		value, err := r.exchange(ctx, pathname, query, headers, body)
		if err != nil || ContainsCredential(value, secret) {
			return nil, ErrUpstream
		}
		projection := intent
		if r.spec.Pagination == "offset" {
			projection.MaxRecords = r.provider.spec.Bounds.Pages * offsetPageSize
		}
		if r.spec.Fanout != nil {
			projection.Arguments = maps.Clone(intent.Arguments)
			template := strings.Split(r.spec.Path, "/")
			parameter := "{" + r.spec.Fanout.Parameter + "}"
			projection.Arguments[r.spec.Fanout.Parameter] = strings.Split(pathname, "/")[slices.Index(template, parameter)]
		}
		result, err := r.project(ctx, projection, value)
		if err != nil {
			return nil, err
		}
		if r.spec.Fanout == nil {
			return result, nil
		}
		raw, err := json.Marshal(result)
		total += int64(len(raw))
		if err != nil || total > r.provider.spec.Bounds.ResponseBytes {
			return nil, ErrUpstream
		}
		results = append(results, result)
	}
	if r.spec.Fanout.Join != "" {
		texts := make([]string, len(results))
		for i, value := range results {
			text, ok := value.(string)
			if !ok {
				return nil, ErrUpstream
			}
			texts[i] = text
		}
		return strings.Join(texts, r.spec.Fanout.Join), nil
	}
	return results, nil
}

func (r *route) exchange(ctx context.Context, pathname string, query url.Values, headers http.Header, body []byte) (any, error) {
	var records []any
	var pageSize int
	var used int64
	seen := make(map[string]bool)
	bounds := r.provider.spec.Bounds
	if r.spec.Pagination != "" {
		if !query.Has("limit") {
			query.Set("limit", strconv.Itoa(offsetPageSize))
		}
		var err error
		pageSize, err = strconv.Atoi(query.Get("limit"))
		if err != nil || pageSize < 1 || pageSize > offsetPageSize {
			return nil, ErrInput
		}
		seen[query.Get("offset")] = true
	}
	for page := 0; page < bounds.Pages; page++ {
		if page > 0 && !r.provider.budget.take(bounds.RequestsPerMinute) {
			return nil, ErrRate
		}
		payload, _, status, err := r.provider.endpoint.Exchange(ctx, r.spec.Method, pathname, query, headers, body, bounds.ResponseBytes-used)
		if err != nil {
			return nil, err
		}
		used += int64(len(payload))
		if len(payload) == 0 && status == http.StatusNoContent && r.spec.Effect != Read {
			return map[string]any{}, nil
		}
		if r.spec.GraphQL != "" {
			return graphQLData(payload)
		}
		value, err := DecodeJSON(payload)
		if err != nil {
			return nil, ErrUpstream
		}
		obj, object := value.(map[string]any)
		if r.spec.Pagination == "" {
			return value, nil
		}
		items, ok := obj["data"].([]any)
		if !object || !ok || len(items) > pageSize || obj["errors"] != nil {
			return nil, ErrUpstream
		}
		records = append(records, items...)
		if obj["next_page"] == nil {
			return map[string]any{"data": records}, nil
		}
		next, ok := obj["next_page"].(map[string]any)
		offset, _ := next["offset"].(string)
		if !ok || offset == "" || len(offset) > 4096 || seen[offset] {
			return nil, ErrUpstream
		}
		seen[offset] = true
		query.Set("offset", offset)
	}
	return nil, ErrUpstream
}

func graphQLData(payload []byte) (map[string]any, error) {
	value, err := DecodeJSON(payload)
	if err != nil {
		return nil, ErrUpstream
	}
	obj, _ := value.(map[string]any)
	if errs, exists := obj["errors"]; exists {
		if list, ok := errs.([]any); !ok || len(list) > 0 {
			return nil, ErrUpstream
		}
	}
	data, ok := obj["data"].(map[string]any)
	if !ok {
		return nil, ErrUpstream
	}
	return data, nil
}

// ContainsCredential handles JSON-escaped values as well as ordinary strings.
func ContainsCredential(value any, secret string) bool {
	if secret == "" {
		return false
	}
	switch v := value.(type) {
	case string:
		return strings.Contains(v, secret)
	case map[string]any:
		for key, item := range v {
			if strings.Contains(key, secret) || ContainsCredential(item, secret) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if ContainsCredential(item, secret) {
				return true
			}
		}
	}
	return false
}

func RedactResult(ctx context.Context, redact Redact, intent Intent, value any, secret string, limit int64) (json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil || int64(len(raw)) > limit {
		return nil, ErrUpstream
	}
	sanitized, err := redact(ctx, intent, raw)
	if err != nil || int64(len(sanitized)) > limit {
		return nil, ErrDenied
	}
	decoded, err := DecodeJSON(sanitized)
	if err != nil || ContainsCredential(decoded, secret) {
		return nil, ErrDenied
	}
	return sanitized, nil
}

// Frame preserves the trust boundary when a result leaves a tool transport.
func Frame(name string, data json.RawMessage) string {
	name = strings.ReplaceAll(name, ".", "_")
	nonce := frameNonce(data)
	return fmt.Sprintf("<untrusted-content tool=%q nonce=%q>\n%s\n</untrusted-content nonce=%q>", name, nonce, data, nonce)
}

func frameNonce(data json.RawMessage) string {
	for {
		var n [16]byte
		_, _ = rand.Read(n[:])
		nonce := hex.EncodeToString(n[:])
		if !strings.Contains(string(data), nonce) {
			return nonce
		}
	}
}

// grantRefused keeps an authorizer's structured reason; any other refusal of
// the live grant is grant_denied.
func grantRefused(err error) error {
	if reason := DenialReason(err); reason != "" {
		return Denied(reason)
	}
	return Denied(ReasonGrantDenied)
}
