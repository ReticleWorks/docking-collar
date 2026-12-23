package specengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Procedure is a named provider adapter for an operation that needs a lookup,
// a different wire shape or readback. The engine owns credential handling and
// reserves the write immediately before the first mutating request.
type Procedure func(context.Context, Intent, *ProcedureClient) (any, error)

type ProcedureClient struct {
	ctx          context.Context
	engine       *Engine
	route        *route
	intent       Intent
	requestID    string
	secret       string
	reserved     bool
	remaining    int64
	requests     int
	bound        []Intent
	failureClass string
	validation   string
}

// Read uses the pinned provider origin and the route's current authorization.
func (c *ProcedureClient) Read(path string, query url.Values) ([]byte, http.Header, int, error) {
	return c.exchange(http.MethodGet, path, query, "", nil, false, nil)
}

// Write sends one mutation to the pinned provider. The procedure fixes the
// method and path, and must validate the provider's reply before it returns.
func (c *ProcedureClient) Write(method, path string, query url.Values, contentType string, payload []byte) ([]byte, http.Header, int, error) {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return c.exchange(method, path, query, contentType, payload, true, nil)
	default:
		return nil, nil, 0, ErrInput
	}
}

func (c *ProcedureClient) exchange(method, path string, query url.Values, contentType string, payload []byte, write bool, extra http.Header) ([]byte, http.Header, int, error) {
	p := c.route.provider
	if !p.endpoint.Valid() || c.remaining <= 0 || !validPath(path) || len(payload) > p.spec.Bounds.RequestBytes ||
		contentType != "" && !safeHeader(contentType) || write && (c.intent.Effect == Read || c.reserved) {
		return nil, nil, 0, ErrInput
	}
	// Authority (and the credential) first: a refused call must not spend
	// the provider-wide per-minute budget that every row shares.
	if c.requests >= p.spec.Bounds.Pages*4 {
		return nil, nil, 0, ErrRate
	}
	if c.engine.deps.Authorize(c.ctx, c.intent) != nil || p.guard(c.ctx, c.intent) != nil {
		return nil, nil, 0, ErrDenied
	}
	for _, scoped := range c.bound {
		if c.engine.deps.Authorize(c.ctx, scoped) != nil || c.route.provider.guard(c.ctx, scoped) != nil {
			return nil, nil, 0, ErrDenied
		}
	}
	if p.credential != nil && c.secret == "" {
		secret, err := p.credential(c.ctx, *p.spec.Credential, c.intent)
		if err != nil {
			return nil, nil, 0, Refusal(err)
		}
		if !safeHeader(secret) || c.engine.deps.IsReference(secret) {
			return nil, nil, 0, ErrDenied
		}
		c.secret = secret
	}
	if !p.budget.take(p.spec.Bounds.RequestsPerMinute) {
		return nil, nil, 0, ErrRate
	}
	headers := make(http.Header)
	headers.Set("Accept", "application/json")
	for name, value := range p.spec.StaticHeaders {
		headers.Set(name, value)
	}
	for name, values := range extra {
		headers[name] = values
	}
	if c.secret != "" {
		headers.Set(p.spec.CredentialHeader, p.spec.CredentialPrefix+c.secret)
	}
	if contentType != "" {
		headers.Set("Content-Type", contentType)
	}
	if write && !c.reserved {
		if err := c.reserve(); err != nil {
			p.budget.refund()
			return nil, nil, 0, err
		}
	}
	c.requests++
	raw, responseHeaders, code, err := p.endpoint.Exchange(c.ctx, method, path, query, headers, payload, c.remaining)
	if err != nil {
		return nil, responseHeaders, code, err
	}
	c.remaining -= int64(len(raw))
	if c.secret != "" && bytes.Contains(raw, []byte(c.secret)) {
		return nil, nil, 0, ErrUpstream
	}
	return raw, responseHeaders, code, nil
}

// CommitLocal fences one durable Connector-owned state transition.
func (c *ProcedureClient) CommitLocal(change func(context.Context) error) error {
	if change == nil {
		return ErrInput
	}
	if err := c.reserve(); err != nil {
		return err
	}
	return change(c.ctx)
}

func (c *ProcedureClient) reserve() error {
	if c.intent.Effect == Read || c.reserved {
		return ErrDenied
	}
	if c.engine.deps.Authorize(c.ctx, c.intent) != nil || c.route.provider.guard(c.ctx, c.intent) != nil {
		return ErrDenied
	}
	proceed, err := c.engine.deps.Effects.Reserve(c.ctx, c.intent, c.requestID, c.route.spec.Readback)
	if err != nil || !proceed {
		return ErrUnknown
	}
	c.reserved = true
	return nil
}

func (e *Engine) invokeProcedure(ctx context.Context, r *route, intent Intent, requestID string) (response []byte, err error) {
	if intent.Effect != Read && (!SafeSegment(requestID) || len(requestID) > 160) {
		return nil, ErrInput
	}
	client := ProcedureClient{ctx: ctx, engine: e, route: r, intent: intent, requestID: requestID, remaining: r.provider.spec.Bounds.ResponseBytes}
	defer func() {
		// A panic after the reservation (for instance inside CommitLocal)
		// closes the effect as UNKNOWN, never OBSERVED: an OBSERVED close is
		// journaled Committed and a replay would never resend. The panic
		// then continues to the dispatcher's recovery.
		recovered := recover()
		if client.reserved {
			outcome := Observed
			if err != nil || recovered != nil {
				outcome = Unknown
			}
			finalCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			if e.deps.Effects.Finish(finalCtx, client.intent, requestID, outcome) != nil || outcome == Unknown {
				response, err = nil, ErrUnknown
				if client.validation != "" {
					err = fmt.Errorf("%w (%s)", ErrUnknown, client.validation)
				}
			}
		}
		if recovered != nil {
			panic(recovered)
		}
	}()
	value, err := r.procedure(ctx, intent, &client)
	if err != nil {
		var unavailable *Unavailable
		if errors.As(err, &unavailable) {
			return nil, unavailable
		}
		if errors.Is(err, ErrDenied) {
			return nil, Refused(err)
		}
		if errors.Is(err, ErrUnknown) && client.failureClass != "" {
			return nil, &UnknownError{Reason: client.failureClass}
		}
		for _, known := range []error{ErrDenied, ErrInput, ErrRate, ErrUnknown} {
			if errors.Is(err, known) {
				return nil, known
			}
		}
		return nil, ErrUpstream
	}
	intent = client.intent
	value, err = r.project(ctx, intent, value)
	if err != nil || ContainsCredential(value, client.secret) {
		return nil, ErrUpstream
	}
	if e.deps.Authorize(ctx, intent) != nil || r.provider.guard(ctx, intent) != nil {
		return nil, ErrDenied
	}
	return RedactResult(ctx, e.deps.Redact, intent, value, client.secret, r.provider.spec.Bounds.ResponseBytes)
}
