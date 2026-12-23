// Package remotemcp calls declared read tools of a remote MCP server over
// Streamable HTTP. The remote catalog never adds a tool or a grant.
package remotemcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/adapters/specengine"
)

const (
	callTimeout  = 45 * time.Second
	discoveryTTL = 20 * time.Second
	bodyLimit    = 2 << 20
	pageLimit    = 8
)

var (
	serviceName = regexp.MustCompile("^[a-z][a-z0-9]{1,39}$")
	toolName    = regexp.MustCompile("^[A-Za-z0-9_-]{1,96}$")
)

// Rule declares one remote read tool. Its schema replaces the remote one.
type Rule struct {
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type Config struct {
	Name         string
	URL          string
	AllowPrivate bool
	Tools        map[string]Rule
	// Credential returns the bearer to send, or is nil for a public server.
	Credential func(context.Context) (string, error)
}

type Service struct {
	endpoint   specengine.Endpoint
	path       string
	credential func(context.Context) (string, error)
	schemas    map[string]specengine.Schema

	mu        sync.Mutex
	offered   map[string]bool // declared tools in the latest remote listing
	refreshed time.Time
}

// New validates a declaration. It does not contact the server.
func New(config Config) (*Service, error) {
	if !serviceName.MatchString(config.Name) {
		return nil, errors.New("name must be 2 to 40 lowercase letters or digits")
	}
	u, err := url.Parse(config.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" {
		return nil, errors.New("url must be the full MCP endpoint without credentials or a query")
	}
	if u.Scheme == "http" && config.Credential != nil {
		return nil, errors.New("token_ref needs an https url")
	}
	endpoint, err := specengine.NewEndpoint(u.Scheme+"://"+u.Host, true, config.AllowPrivate)
	if err != nil {
		return nil, err
	}
	if len(config.Tools) == 0 || len(config.Tools) > 400 {
		return nil, errors.New("tools must declare from 1 to 400 tools")
	}
	s := &Service{endpoint: endpoint, path: u.Path, credential: config.Credential, schemas: map[string]specengine.Schema{}}
	for name, rule := range config.Tools {
		if !toolName.MatchString(name) || rule.Description == "" {
			return nil, fmt.Errorf("tool %q needs a valid name and a description", name)
		}
		schema, err := specengine.CompileInputSchema(rule.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("tool %q input_schema: %w", name, err)
		}
		s.schemas[name] = schema
	}
	return s, nil
}

// Call runs one declared tool. Admit checks the caller's grant again just
// before the request leaves.
func (s *Service) Call(ctx context.Context, tool string, arguments json.RawMessage, admit func() error) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	value, err := specengine.DecodeJSON(arguments)
	args, ok := value.(map[string]any)
	if err != nil || !ok || !specengine.UniqueJSON(arguments) || !s.schemas[tool].Accepts(args) {
		return nil, specengine.ErrInput
	}
	if err := admit(); err != nil {
		return nil, specengine.ErrDenied
	}
	remote, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer remote.close(ctx)
	if err := s.discover(ctx, remote, tool); err != nil {
		return nil, err
	}
	if err := admit(); err != nil {
		return nil, specengine.ErrDenied
	}
	result, err := remote.call(ctx, tool, args)
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

func (s *Service) connect(ctx context.Context) (*session, error) {
	remote := &session{endpoint: s.endpoint, path: s.path, headers: http.Header{}}
	if s.credential != nil {
		secret, err := s.credential(ctx)
		if err != nil || !headerValue(secret) {
			return nil, specengine.ErrCredential
		}
		remote.secret = secret
		remote.headers.Set("Authorization", "Bearer "+secret)
	}
	if err := remote.initialize(ctx); err != nil {
		remote.close(ctx)
		return nil, err
	}
	return remote, nil
}

// discover confirms that the server still offers the tool.
func (s *Service) discover(ctx context.Context, remote *session, tool string) error {
	s.mu.Lock()
	offered, fresh := s.offered, time.Since(s.refreshed) < discoveryTTL
	s.mu.Unlock()
	if !fresh {
		var err error
		if offered, err = remote.list(ctx); err != nil {
			return err
		}
		s.mu.Lock()
		s.offered, s.refreshed = offered, time.Now()
		s.mu.Unlock()
	}
	if !offered[tool] {
		return specengine.ErrUpstream
	}
	return nil
}

func object(raw []byte) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '{' && json.Valid(raw)
}
