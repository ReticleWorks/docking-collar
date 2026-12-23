package specengine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"
)

var (
	ErrDenied   = errors.New("operation refused")
	ErrInput    = errors.New("invalid arguments")
	ErrUpstream = errors.New("provider response unavailable or invalid")
	ErrUnknown  = errors.New("provider outcome UNKNOWN; observe before trying again")
	ErrRate     = errors.New("provider rate budget exhausted")
)

// Unavailable is a refusal whose cause is a missing deployment backend or
// sign-in, not the caller's grant. Its fixed message names what is missing so
// an operator can repair it; it never carries a credential, path or provider
// diagnostic. errors.Is(err, ErrDenied) still holds: the call is refused and
// nothing was dispatched.
type Unavailable struct{ Reason string }

func (u *Unavailable) Error() string        { return u.Reason }
func (u *Unavailable) Is(target error) bool { return target == ErrDenied }

// Refusal keeps an Unavailable cause and collapses every other error to
// ErrDenied, so credential and transport details never reach the caller.
func Refusal(err error) error {
	var u *Unavailable
	if errors.As(err, &u) {
		return u
	}
	return ErrDenied
}

// Endpoint is built from trusted service configuration, never tool arguments.
// Requests cannot override its origin or honor provider redirects.
type Endpoint struct {
	origin url.URL
	client *http.Client
}

var fixedTransport = &http.Transport{
	ForceAttemptHTTP2: true, MaxIdleConns: 100, MaxIdleConnsPerHost: 8,
	IdleConnTimeout: 45 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
}

func NewEndpoint(origin string, transport http.RoundTripper, allowHTTP bool) (Endpoint, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) ||
		strings.ContainsAny(origin, "?#\\") || strings.ContainsFunc(origin, unicode.IsSpace) {
		return Endpoint{}, errors.New("invalid fixed provider origin")
	}
	if transport == nil {
		transport = fixedTransport
	}
	return Endpoint{origin: *u, client: &http.Client{Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (e Endpoint) Valid() bool { return e.client != nil }

func SafeSegment(value string) bool {
	return value != "" && value != "." && value != ".." &&
		!strings.ContainsAny(value, "/\\%?#") && !strings.ContainsFunc(value, unicode.IsControl)
}

// Exchange makes one logical request with a bounded response. The caller owns
// the deadline, approved headers, status policy and result decoding.
func (e Endpoint) Exchange(ctx context.Context, method, pathname string, query url.Values, headers http.Header, body []byte, limit int64) ([]byte, http.Header, int, error) {
	var raw []byte
	headers, status, err := e.Stream(ctx, method, pathname, query, headers, body, limit, func(reader io.Reader, _ http.Header, _ int) error {
		var err error
		raw, err = io.ReadAll(reader)
		return err
	})
	return raw, headers, status, err
}

// Stream permits bounded consumers to return as soon as the relevant response arrives.
func (e Endpoint) Stream(ctx context.Context, method, pathname string, query url.Values, headers http.Header, body []byte, limit int64, consume func(io.Reader, http.Header, int) error) (http.Header, int, error) {
	return e.send(ctx, method, pathname, query, headers, bytes.NewReader(body), int64(len(body)), limit, consume, false)
}

func (e Endpoint) send(ctx context.Context, method, pathname string, query url.Values, headers http.Header, body io.Reader, length, limit int64, consume func(io.Reader, http.Header, int) error, bridge bool) (http.Header, int, error) {
	if !e.Valid() || !validPath(pathname) || limit < 1 || limit > 32<<20 {
		return nil, 0, ErrInput
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, 0, ErrInput
	}
	u := e.origin
	u.Path = pathname
	u.RawQuery = query.Encode()
	if length == 0 {
		body = nil
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, 0, ErrInput
	}
	req.GetBody = nil
	req.ContentLength = length
	if headers != nil {
		req.Header = headers.Clone()
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, 0, ErrUpstream
	}
	defer resp.Body.Close()
	// A redirect or provider error body can contain secrets or attacker text.
	if (resp.StatusCode < 200 || resp.StatusCode >= 300) &&
		!(bridge && (resp.StatusCode == 422 || resp.StatusCode == 503 || resp.StatusCode == 502)) {
		return resp.Header, resp.StatusCode, ErrUpstream
	}
	reader := &io.LimitedReader{R: resp.Body, N: limit + 1}
	err = consume(reader, resp.Header, resp.StatusCode)
	if err != nil || reader.N == 0 {
		return nil, resp.StatusCode, ErrUpstream
	}
	return resp.Header, resp.StatusCode, nil
}

func validPath(pathname string) bool {
	return strings.HasPrefix(pathname, "/") && path.Clean(pathname) == pathname &&
		!strings.ContainsAny(pathname, "%?#\\") && !strings.ContainsFunc(pathname, unicode.IsControl)
}
