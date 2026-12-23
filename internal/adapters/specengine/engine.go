package specengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/audit"
)

// Intent is one validated call: who asks for which operation with what.
type Intent struct {
	Caller    string
	Route     string
	Provider  string
	Operation string
	Effect    Effect
	Digest    string
	arguments map[string]any
}

// Call is one tool call. ID names its receipt.
type Call struct {
	Caller    string
	ID        string
	Arguments json.RawMessage
}

// Journal keeps the receipts of writes. Reserve is false when the ID already
// has a receipt, which never authorizes another request.
type Journal interface {
	Reserve(ctx context.Context, intent Intent, id string) (bool, error)
	Finish(ctx context.Context, intent Intent, id string, outcome audit.Outcome) error
}

type Dependencies struct {
	// Authorize checks the caller's current grant. It runs before the request
	// and again before the result is returned.
	Authorize func(context.Context, Intent) error
	Redact    func(json.RawMessage) (json.RawMessage, error)
	ValidRef  func(string) bool
	Secret    func(ctx context.Context, ref string) (string, error)
	Journal   Journal
}

type Engine struct {
	deps   Dependencies
	routes map[string]*route
}

type provider struct {
	spec     ProviderSpec
	endpoint Endpoint
	budget   budget
}

type route struct {
	spec     RouteSpec
	provider *provider
}

// budget counts the requests to one provider in the current minute.
type budget struct {
	mu     sync.Mutex
	minute time.Time
	calls  int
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

// Compile validates every catalog before any route becomes visible.
func Compile(catalogs []Catalog, deps Dependencies) (*Engine, error) {
	e := &Engine{deps: deps, routes: make(map[string]*route)}
	providers := make(map[string]bool)
	for _, catalog := range catalogs {
		spec := catalog.Provider
		if err := spec.validate(deps.ValidRef); err != nil {
			return nil, fmt.Errorf("provider %q: %w", spec.ID, err)
		}
		if providers[spec.ID] {
			return nil, fmt.Errorf("two catalogs declare provider %q", spec.ID)
		}
		providers[spec.ID] = true
		if len(catalog.Routes) == 0 {
			return nil, fmt.Errorf("provider %q has no routes", spec.ID)
		}
		endpoint, err := NewEndpoint(spec.Origin, spec.AllowHTTP, spec.AllowPrivate)
		if err != nil {
			return nil, fmt.Errorf("provider %q: %w", spec.ID, err)
		}
		p := &provider{spec: spec, endpoint: endpoint}
		for _, routeSpec := range catalog.Routes {
			if err := routeSpec.validate(spec); err != nil {
				return nil, fmt.Errorf("route %q: %w", routeSpec.Name, err)
			}
			r := &route{spec: routeSpec, provider: p}
			for _, name := range append([]string{routeSpec.Name}, routeSpec.Aliases...) {
				if !namePattern.MatchString(name) || e.routes[name] != nil {
					return nil, fmt.Errorf("route name %q is invalid or already used", name)
				}
				e.routes[name] = r
			}
		}
	}
	return e, nil
}

// Names lists every route and alias in order.
func (e *Engine) Names() []string {
	names := make([]string, 0, len(e.routes))
	for name := range e.routes {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Route returns the definition behind a route name or alias.
func (e *Engine) Route(name string) (provider string, spec RouteSpec) {
	r := e.routes[name]
	return r.provider.spec.ID, r.spec
}

// Invoke validates and sends one call. A write reserves its receipt first and
// records the outcome afterwards.
func (e *Engine) Invoke(ctx context.Context, name string, call Call) (json.RawMessage, error) {
	r := e.routes[name]
	bounds := r.provider.spec.Bounds
	ctx, cancel := context.WithTimeout(ctx, bounds.timeout())
	defer cancel()
	intent, err := r.intent(call)
	if err != nil {
		return nil, err
	}
	paths, err := r.paths(intent.arguments)
	if err != nil {
		return nil, err
	}
	req, err := r.request(intent.arguments)
	if err != nil {
		return nil, err
	}
	// The grant comes before the credential and the shared budget, so a refused
	// call uses neither.
	if e.deps.Authorize(ctx, intent) != nil {
		return nil, ErrDenied
	}
	var secret string
	if credential := r.provider.spec.Credential; credential != nil {
		secret, err = e.deps.Secret(ctx, credential.Ref)
		if err != nil || !safeHeader(secret) {
			return nil, ErrCredential
		}
		req.headers.Set(r.provider.spec.CredentialHeader, r.provider.spec.CredentialPrefix+secret)
	}
	var value any
	if r.spec.Effect == Read {
		value, err = e.read(ctx, r, intent, paths, req)
	} else {
		value, err = e.write(ctx, r, intent, call.ID, paths[0], req)
	}
	if err != nil {
		return nil, err
	}
	if e.deps.Authorize(ctx, intent) != nil {
		return nil, ErrDenied
	}
	return e.release(value, secret, bounds.ResponseBytes)
}

func (e *Engine) read(ctx context.Context, r *route, intent Intent, paths []string, req wireRequest) (any, error) {
	results := make([]any, 0, len(paths))
	for i, pathname := range paths {
		if i > 0 && e.deps.Authorize(ctx, intent) != nil {
			return nil, ErrDenied
		}
		value, err := r.pages(ctx, pathname, req)
		if err != nil {
			return nil, err
		}
		results = append(results, value)
	}
	if r.spec.Fanout == nil {
		return results[0], nil
	}
	if r.spec.Fanout.Join == "" {
		return results, nil
	}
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

func (e *Engine) write(ctx context.Context, r *route, intent Intent, id, pathname string, req wireRequest) (value any, err error) {
	if !r.provider.budget.take(r.provider.spec.Bounds.RequestsPerMinute) {
		return nil, ErrRate
	}
	started, err := e.deps.Journal.Reserve(ctx, intent, id)
	if err != nil {
		return nil, ErrDenied // no receipt, no request
	}
	if !started {
		return nil, ErrRepeated
	}
	outcome := audit.Unknown
	// The deferred call also closes the receipt if the exchange panics.
	defer func() {
		final, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		if e.deps.Journal.Finish(final, intent, id, outcome) != nil || outcome == audit.Unknown {
			value, err = nil, ErrUnknown
		}
	}()
	value, err = r.exchange(ctx, pathname, req, r.provider.spec.Bounds.ResponseBytes)
	var status *StatusError
	switch {
	case err == nil:
		outcome = audit.Observed
	case errors.As(err, &status) && status.Rejected():
		outcome = audit.Refused
	}
	return value, err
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
	return Intent{
		Caller: call.Caller, Route: r.spec.Name, Provider: r.provider.spec.ID, Operation: r.spec.Operation,
		Effect: r.spec.Effect, Digest: Digest(r.provider.spec.ID, r.spec.Operation, args), arguments: args,
	}, nil
}

// Digest hashes a deterministic JSON encoding, which keeps field boundaries and
// types, so two different calls cannot share a digest.
func Digest(parts ...any) string {
	raw, err := json.Marshal(parts)
	if err != nil {
		panic(err) // every part is a string or decoded JSON
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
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
			for part := range strings.SplitSeq(source, ",") {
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

type wireRequest struct {
	query   url.Values
	headers http.Header
	body    []byte
}

func (r *route) request(args map[string]any) (wireRequest, error) {
	req := wireRequest{query: url.Values{}, headers: http.Header{"Accept": {"application/json"}}}
	for key, value := range mapped(r.spec.Query, args) {
		switch v := value.(type) {
		case string, json.Number, bool:
			req.query.Set(key, fmt.Sprint(v))
		case []any:
			items := make([]string, len(v))
			for i, item := range v {
				text, ok := item.(string)
				if !ok {
					return req, ErrInput
				}
				items[i] = text
			}
			req.query.Set(key, strings.Join(items, ","))
		default:
			return req, ErrInput
		}
	}
	for key, value := range r.provider.spec.StaticHeaders {
		req.headers.Set(key, value)
	}
	for key, value := range mapped(r.spec.Headers, args) {
		text, _ := value.(string)
		if !safeHeader(text) {
			return req, ErrInput
		}
		req.headers.Set(key, text)
	}
	body := mapped(r.spec.Body, args)
	switch {
	case r.spec.RawBody != "":
		content, _ := args[r.spec.RawBody].(string)
		req.body = []byte(content)
		req.headers.Set("Content-Type", "application/octet-stream")
	case r.spec.GraphQL != "":
		body = map[string]any{"query": r.spec.GraphQL, "variables": body}
	case r.spec.BodyRoot != "":
		body = map[string]any{r.spec.BodyRoot: body}
	case len(r.spec.Body) == 0:
		body = nil
	}
	if r.spec.RawBody == "" && body != nil {
		req.body, _ = json.Marshal(body)
		req.headers.Set("Content-Type", "application/json")
	}
	if len(req.body) > r.provider.spec.Bounds.RequestBytes {
		return req, ErrInput
	}
	return req, nil
}

// exchange sends one request and decodes its JSON reply.
func (r *route) exchange(ctx context.Context, pathname string, req wireRequest, limit int64) (any, error) {
	payload, _, err := r.provider.endpoint.Exchange(ctx, r.spec.Method, pathname, req.query, req.headers, req.body, limit)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 && r.spec.Effect != Read {
		return map[string]any{}, nil // many write endpoints reply 200, 201, 202 or 204 with no body
	}
	value, err := DecodeJSON(payload)
	if err != nil {
		return nil, ErrUpstream
	}
	if r.spec.GraphQL == "" {
		return value, nil
	}
	object, _ := value.(map[string]any)
	if problems, _ := object["errors"].([]any); len(problems) > 0 {
		return nil, ErrUpstream
	}
	data, ok := object["data"].(map[string]any)
	if !ok {
		return nil, ErrUpstream
	}
	return data, nil
}

// pages reads one route, following offset pagination up to the page bound.
func (r *route) pages(ctx context.Context, pathname string, req wireRequest) (any, error) {
	bounds := r.provider.spec.Bounds
	if r.spec.Pagination == "" {
		if !r.provider.budget.take(bounds.RequestsPerMinute) {
			return nil, ErrRate
		}
		return r.exchange(ctx, pathname, req, bounds.ResponseBytes)
	}
	if !req.query.Has("limit") {
		req.query.Set("limit", strconv.Itoa(offsetPageSize))
	}
	size, err := strconv.Atoi(req.query.Get("limit"))
	if err != nil || size < 1 || size > offsetPageSize {
		return nil, ErrInput
	}
	records := []any{}
	seen := map[string]bool{req.query.Get("offset"): true}
	for range bounds.Pages {
		if !r.provider.budget.take(bounds.RequestsPerMinute) {
			return nil, ErrRate
		}
		value, err := r.exchange(ctx, pathname, req, bounds.ResponseBytes)
		if err != nil {
			return nil, err
		}
		object, _ := value.(map[string]any)
		items, ok := object["data"].([]any)
		if !ok || len(items) > size || object["errors"] != nil {
			return nil, ErrUpstream
		}
		records = append(records, items...)
		if object["next_page"] == nil {
			return map[string]any{"data": records}, nil
		}
		next, _ := object["next_page"].(map[string]any)
		offset, _ := next["offset"].(string)
		if offset == "" || len(offset) > 4096 || seen[offset] {
			return nil, ErrUpstream
		}
		seen[offset] = true
		req.query.Set("offset", offset)
	}
	return nil, ErrUpstream // more pages than the bound allows
}

// ContainsCredential finds a released secret in any decoded string.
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
		return slices.ContainsFunc(v, func(item any) bool { return ContainsCredential(item, secret) })
	}
	return false
}

// release withholds an oversized reply or one that echoes the credential, and
// redacts the rest.
func (e *Engine) release(value any, secret string, limit int64) (json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil || int64(len(raw)) > limit || ContainsCredential(value, secret) {
		return nil, ErrUpstream
	}
	clean, err := e.deps.Redact(raw)
	if err != nil {
		return nil, ErrUpstream
	}
	return clean, nil
}
