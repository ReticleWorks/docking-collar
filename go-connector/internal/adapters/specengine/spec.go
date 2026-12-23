package specengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
)

type Effect string

const (
	Read            Effect = "read"
	WriteIdempotent Effect = "write_idempotent"
	WriteSideEffect Effect = "write_side_effect"
)

type Credential struct {
	Caller  string `json:"caller"`
	Ref     string `json:"ref,omitempty"`
	Binding string `json:"binding,omitempty"`
}

type Bounds struct {
	TimeoutMillis     int   `json:"timeout_ms"`
	RequestBytes      int   `json:"request_bytes"`
	ResponseBytes     int64 `json:"response_bytes"`
	Pages             int   `json:"pages"`
	RequestsPerMinute int   `json:"requests_per_minute"`
}

type Fanout struct {
	Source    string `json:"source"`
	Parameter string `json:"parameter"`
	MaxItems  int    `json:"max_items"`
	CSV       bool   `json:"csv,omitempty"`
	Join      string `json:"join,omitempty"`
}

type RouteSpec struct {
	Name        string            `json:"name"`
	Aliases     []string          `json:"aliases,omitempty"`
	Provider    string            `json:"provider"`
	Operation   string            `json:"operation"`
	Description string            `json:"description"`
	Effect      Effect            `json:"effect"`
	Grant       string            `json:"grant,omitempty"`
	Repeat      string            `json:"repeat_safety,omitempty"`
	Destructive bool              `json:"destructive_hint,omitempty"`
	Schema      Schema            `json:"input_schema"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Procedure   string            `json:"procedure,omitempty"`
	Query       map[string]string `json:"query,omitempty"`
	Body        map[string]string `json:"body,omitempty"`
	BodyRoot    string            `json:"body_root,omitempty"`
	RawBody     string            `json:"raw_body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	GraphQL     string            `json:"graphql,omitempty"`
	Encoder     string            `json:"encoder,omitempty"`
	Resources   map[string]string `json:"resources"`
	Profiles    []string          `json:"profiles"`
	Approval    string            `json:"approval,omitempty"`
	Readback    string            `json:"readback,omitempty"`
	Projector   string            `json:"projector"`
	Pagination  string            `json:"pagination,omitempty"`
	Fanout      *Fanout           `json:"fanout,omitempty"`
}

type ProviderSpec struct {
	ID               string            `json:"id"`
	Owner            string            `json:"owner,omitempty"`
	Origin           string            `json:"origin"`
	Local            bool              `json:"local,omitempty"`
	AllowHTTP        bool              `json:"allow_http,omitempty"`
	RequireTransport bool              `json:"require_transport,omitempty"`
	ReadPOST         bool              `json:"read_post,omitempty"`
	Credential       *Credential       `json:"credential,omitempty"`
	Public           bool              `json:"public,omitempty"`
	CredentialHeader string            `json:"credential_header,omitempty"`
	CredentialPrefix string            `json:"credential_prefix,omitempty"`
	StaticHeaders    map[string]string `json:"static_headers,omitempty"`
	Bounds           Bounds            `json:"bounds"`
}

type Catalog struct {
	Provider ProviderSpec `json:"provider"`
	Routes   []RouteSpec  `json:"routes"`
}

const offsetPageSize = 100

// Authorize receives the canonical validated intent. Disclosure repeats the
// check with the current authority after the upstream has responded.
type Intent struct {
	Caller    string
	Profile   string
	Route     string
	Provider  string
	Operation string
	Effect    Effect
	Approval  string
	Digest    string
	Resources map[string]any
	Arguments map[string]any
	Grant     string
	Procedure string

	// MaxRecords is only set for projection of engine-paginated responses.
	MaxRecords int
}

type Call struct {
	Caller    string
	Profile   string
	RequestID string
	Arguments json.RawMessage
}

type Authorize func(context.Context, Intent) error
type Redact func(context.Context, Intent, json.RawMessage) (json.RawMessage, error)
type CredentialReader func(context.Context, Credential, Intent) (string, error)
type ProviderGuard func(context.Context, Intent) error
type Projector func(context.Context, Intent, any) (any, error)
type Encoder func(context.Context, Intent, map[string]any, map[string]any) error
type Readback func(context.Context, Intent, string) (any, error)

type Outcome = audit.Outcome

const (
	Observed = audit.Observed
	Unknown  = audit.Unknown
)

type Effects = audit.Writer[Intent]

type Dependencies struct {
	// PermitProfile resolves host profile unions and row-bound personal ceilings
	// for routes also available to unfiltered callers.
	PermitProfile func(profile, canonical, caller string) bool
	Authorize     Authorize
	Redact        Redact
	Resolve       func(Credential) (Credential, CredentialReader, bool)
	// ValidReference is required for credentials declared by reference.
	ValidReference func(string) bool
	// IsReference rejects a reference accidentally returned in place of its value.
	IsReference func(string) bool
	Effects     Effects
	Guards      map[string]ProviderGuard
	Projectors  map[string]Projector
	Readbacks   map[string]Readback
	Encoders    map[string]Encoder
	Procedures  map[string]Procedure
	// Transport optionally wires an admitted named transport or an isolated fixture.
	Transport func(provider string) http.RoundTripper
}

var (
	namePattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,127}$`)
	callerPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(/[a-z][a-z0-9_-]*)*$`)
	wireKey       = regexp.MustCompile(`^[A-Za-z0-9_$.\[\]-]{1,128}$`)
	placeholder   = regexp.MustCompile(`^\{([A-Za-z0-9_]+)\}$`)
)

func DecodeCatalog(raw []byte) (Catalog, error) {
	if !UniqueJSON(raw) {
		return Catalog{}, errors.New("invalid or ambiguous catalog JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var catalog Catalog
	if err := d.Decode(&catalog); err != nil {
		return Catalog{}, err
	}
	if d.Decode(new(any)) != io.EOF {
		return Catalog{}, errors.New("trailing catalog data")
	}
	return catalog, nil
}

func (b Bounds) timeout() time.Duration { return time.Duration(b.TimeoutMillis) * time.Millisecond }
func (b Bounds) valid() bool {
	return b.TimeoutMillis > 0 && b.TimeoutMillis <= 360000 &&
		b.RequestBytes > 0 && b.RequestBytes <= 16<<20 &&
		b.ResponseBytes > 0 && b.ResponseBytes <= 32<<20 &&
		b.Pages > 0 && b.Pages <= 100 && b.RequestsPerMinute > 0 && b.RequestsPerMinute <= 6000
}

func (s *RouteSpec) validate(provider ProviderSpec, dep Dependencies) error {
	if err := s.Schema.compile(); err != nil {
		return fmt.Errorf("input_schema: %w", err)
	}
	if !namePattern.MatchString(s.Name) || s.Provider != provider.ID || !namePattern.MatchString(s.Operation) || s.Description == "" ||
		!s.Schema.closedObject() || !validPath(s.Path) ||
		len(s.Profiles) == 0 || dep.Projectors[s.Projector] == nil || s.Resources == nil {
		return errors.New("invalid route definition")
	}
	if provider.Local && (s.Method != "LOCAL" || s.Procedure == "" || s.Path != "/") {
		return errors.New("local providers require named local operations")
	}
	if s.Procedure != "" && (dep.Procedures[s.Procedure] == nil || s.Encoder != "" ||
		s.GraphQL != "" || s.Pagination != "" || s.Fanout != nil || len(s.Query)+len(s.Body)+len(s.Headers) != 0 ||
		s.RawBody != "" || s.BodyRoot != "" || strings.ContainsAny(s.Path, "{}")) {
		return errors.New("procedure needs a bound implementation and a fixed wire entry point")
	}
	if s.Encoder != "" && dep.Encoders[s.Encoder] == nil {
		return errors.New("unresolved provider encoder")
	}
	for _, profile := range s.Profiles {
		if !namePattern.MatchString(profile) {
			return errors.New("invalid profile ceiling")
		}
	}
	switch s.Effect {
	case Read:
		if s.Approval != "" || s.Readback != "" ||
			!provider.Local && s.Method != http.MethodGet && !(s.Method == http.MethodPost && (s.GraphQL != "" || provider.ReadPOST && (s.Encoder != "" || s.Procedure != ""))) {
			return errors.New("read route has an effectful method or recovery")
		}
	case WriteSideEffect, WriteIdempotent:
		if dep.Effects == nil || !namePattern.MatchString(s.Approval) || dep.Readbacks[s.Readback] == nil ||
			!provider.Local && !slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, s.Method) {
			return errors.New("write route needs effect ledger, approval and readback")
		}
	default:
		return errors.New("unclassified effect")
	}
	if s.GraphQL != "" {
		kind := "mutation "
		if s.Effect == Read {
			kind = "query "
		}
		if s.Method != http.MethodPost || !validGraphQL(s.GraphQL, kind) || s.BodyRoot != "" {
			return errors.New("GraphQL operation disagrees with effect or method")
		}
	}
	var fanoutBound bool
	for _, segment := range strings.Split(s.Path, "/")[1:] {
		if match := placeholder.FindStringSubmatch(segment); match != nil {
			if s.Fanout != nil && match[1] == s.Fanout.Parameter {
				fanoutBound = true
				continue
			}
			if s.Schema.Properties[match[1]].Type != "string" || !slices.Contains(s.Schema.Required, match[1]) {
				return errors.New("path parameter must be a required string")
			}
			continue
		}
		if strings.ContainsAny(segment, "{}") {
			return errors.New("invalid path template")
		}
	}
	if s.Fanout != nil && (!fanoutBound || s.Effect != Read || s.Method != http.MethodGet ||
		s.Fanout.MaxItems < 1 || s.Fanout.MaxItems > 50 || s.Pagination != "" ||
		!slices.Contains(s.Schema.Required, s.Fanout.Source)) {
		return errors.New("fanout requires a bounded read with a declared path parameter")
	}
	for _, fields := range []map[string]string{s.Query, s.Body, s.Resources} {
		for dest, source := range fields {
			if !wireKey.MatchString(dest) {
				return errors.New("invalid mapping destination")
			}
			if _, ok := s.Schema.Properties[source]; !ok {
				return errors.New("unresolved mapping source")
			}
		}
	}
	if s.BodyRoot != "" && (!wireKey.MatchString(s.BodyRoot) || s.Method == http.MethodGet) ||
		len(s.Body) > 0 && s.Method == http.MethodGet {
		return errors.New("invalid body mapping")
	}
	if s.RawBody != "" && (s.Effect == Read || s.GraphQL != "" || len(s.Body) > 0 || s.BodyRoot != "" ||
		s.Schema.Properties[s.RawBody].Type != "string" || !slices.Contains(s.Schema.Required, s.RawBody)) {
		return errors.New("raw upload body requires one bounded string input")
	}
	for header, source := range s.Headers {
		if !slices.Contains([]string{"If-Match", "If-None-Match"}, header) || s.Schema.Properties[source].Type != "string" {
			return errors.New("header mapping is not allowlisted")
		}
	}
	if s.Pagination != "" && (s.Pagination != "offset" || s.Effect != Read || s.Method != http.MethodGet) {
		return errors.New("unsupported pagination")
	}
	return nil
}

// The catalog uses one named GraphQL operation with literals restricted to
// names/numbers and variables. Strings and fragments belong in variables or
// in dedicated provider operations.
func validGraphQL(document, kind string) bool {
	doc := strings.TrimSpace(document)
	if !strings.HasPrefix(doc, kind) || strings.ContainsAny(doc, "\"'#@") {
		return false
	}
	var braces, parens int
	for i, r := range doc {
		switch r {
		case '(':
			parens++
		case ')':
			parens--
		case '{':
			braces++
		case '}':
			braces--
			if braces == 0 && parens == 0 {
				return i == len(doc)-1
			}
		}
		if braces < 0 || parens < 0 {
			return false
		}
	}
	return false
}

func catalogError(name string, err error) error { return fmt.Errorf("compile %s: %w", name, err) }
