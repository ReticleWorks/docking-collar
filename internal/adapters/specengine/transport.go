package specengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/version"
)

var (
	ErrDenied     = errors.New("operation refused")
	ErrInput      = errors.New("invalid arguments")
	ErrCredential = errors.New("service credential unavailable")
	ErrRate       = errors.New("service request budget exhausted")
	ErrRepeated   = errors.New("this operation already has a receipt")
	ErrUpstream   = errors.New("service response unavailable or invalid")
	ErrUnknown    = errors.New("service outcome unknown")
)

// StatusError is an ErrUpstream whose HTTP status is known. The response body
// can hold secrets or hostile text, so it is never kept.
type StatusError struct{ Status int }

func (e *StatusError) Error() string        { return fmt.Sprintf("service returned HTTP %d", e.Status) }
func (e *StatusError) Is(target error) bool { return target == ErrUpstream }

// Rejected reports that the service answered and declined the request.
func (e *StatusError) Rejected() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != http.StatusRequestTimeout
}

// Endpoint is built from trusted service configuration, never tool arguments.
// Requests cannot override its origin or follow a redirect.
type Endpoint struct {
	origin url.URL
	client *http.Client
}

var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// dialable checks the address a name resolved to, at connection time, so a DNS
// answer cannot point a public service at this machine, the local network or a
// cloud metadata endpoint.
func dialable(address netip.Addr, loopback, private bool) bool {
	address = address.Unmap()
	switch {
	case address.IsLoopback():
		return loopback || private
	case address.IsPrivate(), sharedAddresses.Contains(address):
		return private
	}
	return address.IsGlobalUnicast() // excludes link-local, multicast and unspecified
}

func newTransport(loopback, private bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil || !dialable(target.Addr(), loopback, private) {
			return errors.New("the service resolved to an address that is not allowed")
		}
		return nil
	}}
	return &http.Transport{DialContext: dialer.DialContext, ForceAttemptHTTP2: true, MaxIdleConns: 100,
		MaxIdleConnsPerHost: 8, IdleConnTimeout: 45 * time.Second, TLSHandshakeTimeout: 5 * time.Second}
}

// NewEndpoint pins an origin. Plain HTTP works only for a loopback origin, and
// allowPrivate admits private network addresses.
func NewEndpoint(origin string, allowHTTP, allowPrivate bool) (Endpoint, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) ||
		strings.ContainsAny(origin, "?#\\") || strings.ContainsFunc(origin, unicode.IsSpace) {
		return Endpoint{}, errors.New("origin must be scheme and host only, with https unless allow_http is set")
	}
	loopback := authority.IsLoopback(u.Hostname())
	if u.Scheme == "http" && !loopback {
		return Endpoint{}, errors.New("plain HTTP is accepted only for a loopback origin")
	}
	if address, err := netip.ParseAddr(u.Hostname()); err == nil && !dialable(address, loopback, allowPrivate) {
		return Endpoint{}, errors.New("origin is a private or link-local address; a private one needs allow_private")
	}
	return Endpoint{origin: *u, client: &http.Client{Transport: newTransport(loopback, allowPrivate),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// SafeSegment accepts a value that stays one path segment.
func SafeSegment(value string) bool {
	return value != "" && value != "." && value != ".." &&
		!strings.ContainsAny(value, "/\\%?#") && !strings.ContainsFunc(value, unicode.IsControl)
}

func safeHeader(value string) bool {
	return value != "" && len(value) <= 8192 && !strings.ContainsFunc(value, unicode.IsControl)
}

// Exchange makes one request and reads a bounded response.
func (e Endpoint) Exchange(ctx context.Context, method, pathname string, query url.Values, headers http.Header, body []byte, limit int64) (raw []byte, status int, err error) {
	_, err = e.Stream(ctx, method, pathname, query, headers, body, limit, func(reader io.Reader, _ http.Header, code int) error {
		status = code
		raw, err = io.ReadAll(reader)
		return err
	})
	return raw, status, err
}

// Stream lets a bounded consumer return as soon as its response has arrived.
func (e Endpoint) Stream(ctx context.Context, method, pathname string, query url.Values, headers http.Header, body []byte, limit int64, consume func(io.Reader, http.Header, int) error) (http.Header, error) {
	if !validPath(pathname) || limit < 1 {
		return nil, ErrInput
	}
	u := e.origin
	u.Path = pathname
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrInput
	}
	req.GetBody = nil // never replay a request body
	req.Header = headers.Clone()
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "docking-collar/"+version.Version)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, ErrUpstream
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &StatusError{resp.StatusCode}
	}
	reader := &io.LimitedReader{R: resp.Body, N: limit + 1}
	if consume(reader, resp.Header, resp.StatusCode) != nil || reader.N == 0 {
		return nil, ErrUpstream
	}
	return resp.Header, nil
}

// validPath accepts a clean absolute path, with or without one trailing slash.
func validPath(pathname string) bool {
	clean := path.Clean(pathname)
	return strings.HasPrefix(pathname, "/") && (pathname == clean || clean != "/" && pathname == clean+"/") &&
		!strings.ContainsAny(pathname, "%?#\\") && !strings.ContainsFunc(pathname, unicode.IsControl)
}
