// Package specengine turns a JSON catalog into tools that call one HTTP service.
// The catalog fixes the origin, method, path and credential. A tool argument
// can fill a declared field, never choose where a request goes.
package specengine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Effect is the risk of a route. Write and Destructive are refused unless the
// policy grants them, and each call leaves a receipt.
type Effect string

const (
	Read        Effect = "read"
	Write       Effect = "write"
	Destructive Effect = "destructive"
)

// Credential names where the service key is read from. Caller is a free label.
type Credential struct {
	Caller string `json:"caller,omitempty"`
	Ref    string `json:"ref"`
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
	Provider    string            `json:"provider,omitempty"`
	Operation   string            `json:"operation"`
	Description string            `json:"description"`
	Effect      Effect            `json:"effect"`
	Schema      Schema            `json:"input_schema"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Query       map[string]string `json:"query,omitempty"`
	Body        map[string]string `json:"body,omitempty"`
	BodyRoot    string            `json:"body_root,omitempty"`
	RawBody     string            `json:"raw_body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	GraphQL     string            `json:"graphql,omitempty"`
	Profiles    []string          `json:"profiles,omitempty"`
	Pagination  string            `json:"pagination,omitempty"`
	Fanout      *Fanout           `json:"fanout,omitempty"`

	// Earlier catalogs carry these two fields. Only the values that change
	// nothing are accepted.
	Projector string            `json:"projector,omitempty"`
	Resources map[string]string `json:"resources,omitempty"`
}

type ProviderSpec struct {
	ID               string            `json:"id"`
	Origin           string            `json:"origin"`
	AllowHTTP        bool              `json:"allow_http,omitempty"`
	AllowPrivate     bool              `json:"allow_private,omitempty"`
	Public           bool              `json:"public,omitempty"`
	Credential       *Credential       `json:"credential,omitempty"`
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

var (
	namePattern = regexp.MustCompile("^[a-z][a-z0-9_-]{0,127}$")
	wireKey     = regexp.MustCompile(`^[A-Za-z0-9_$.\[\]-]{1,128}$`)
	placeholder = regexp.MustCompile(`^\{([A-Za-z0-9_]+)\}$`)
	fixedHeader = regexp.MustCompile("^(Accept|Accept-Language|User-Agent|[A-Za-z][A-Za-z0-9-]{0,48}-Version)$")
	writeMethod = []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
)

func DecodeCatalog(raw []byte) (Catalog, error) {
	var catalog Catalog
	if !json.Valid(raw) {
		// Decode again for the position of the syntax error.
		return catalog, json.Unmarshal(raw, &catalog)
	}
	if !UniqueJSON(raw) {
		return catalog, errors.New("the catalog repeats a field name")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&catalog); err != nil {
		return Catalog{}, err
	}
	if d.Decode(new(any)) != io.EOF {
		return Catalog{}, errors.New("the catalog must contain one JSON object")
	}
	return catalog, nil
}

func (b Bounds) timeout() time.Duration { return time.Duration(b.TimeoutMillis) * time.Millisecond }

func (b Bounds) validate() error {
	for _, field := range []struct {
		name       string
		value, max int64
	}{
		{"timeout_ms", int64(b.TimeoutMillis), 60000},
		{"request_bytes", int64(b.RequestBytes), 16 << 20},
		{"response_bytes", b.ResponseBytes, 32 << 20},
		{"pages", int64(b.Pages), 100},
		{"requests_per_minute", int64(b.RequestsPerMinute), 6000},
	} {
		if field.value < 1 || field.value > field.max {
			return fmt.Errorf("bounds.%s must be from 1 to %d", field.name, field.max)
		}
	}
	return nil
}

func (p ProviderSpec) validate(validRef func(string) bool) error {
	if !namePattern.MatchString(p.ID) {
		return errors.New("provider id must be a lowercase name")
	}
	if err := p.Bounds.validate(); err != nil {
		return err
	}
	if p.Public == (p.Credential != nil) {
		return errors.New("declare either public: true or a credential")
	}
	if p.Credential != nil {
		if p.AllowHTTP {
			return errors.New("a credential needs an HTTPS origin")
		}
		if !validRef(p.Credential.Ref) {
			return errors.New("credential.ref must be env:NAME or file:/absolute/path")
		}
		if !slices.Contains([]string{"Authorization", "X-Api-Key"}, p.CredentialHeader) {
			return errors.New("credential_header must be Authorization or X-Api-Key")
		}
		if !slices.Contains([]string{"", "Bearer "}, p.CredentialPrefix) {
			return errors.New(`credential_prefix must be empty or "Bearer "`)
		}
	} else if p.CredentialHeader != "" || p.CredentialPrefix != "" {
		return errors.New("credential_header and credential_prefix need a credential")
	}
	for name, value := range p.StaticHeaders {
		// Only names that never carry a secret are accepted, so a key cannot
		// end up in a catalog file.
		if !fixedHeader.MatchString(name) {
			return fmt.Errorf("static_headers cannot set %q; use Accept, Accept-Language, User-Agent or a *-Version header, and put keys in credential", name)
		}
		if !safeHeader(value) || len(value) > 256 {
			return fmt.Errorf("static_headers value of %q must be 1 to 256 printable characters", name)
		}
	}
	return nil
}

func (s *RouteSpec) validate(provider ProviderSpec) error {
	if err := s.Schema.compile(); err != nil {
		return fmt.Errorf("input_schema: %w", err)
	}
	if !s.Schema.closedObject() {
		return errors.New("input_schema must be an object with additionalProperties: false")
	}
	if !namePattern.MatchString(s.Name) || !namePattern.MatchString(s.Operation) || s.Description == "" {
		return errors.New("name and operation must be lowercase names, and description must not be empty")
	}
	if s.Provider != "" && s.Provider != provider.ID {
		return fmt.Errorf("provider must be %q", provider.ID)
	}
	if s.Projector != "" && s.Projector != "verified" || len(s.Resources) != 0 {
		return errors.New(`projector accepts only "verified" and resources only {}`)
	}
	if !validPath(s.Path) {
		return errors.New("path must start with / and contain no empty, . or .. segment, %, ? or #")
	}
	switch s.Effect {
	case Read:
		if s.Method != http.MethodGet && (s.Method != http.MethodPost || s.GraphQL == "") {
			return errors.New("a read uses GET, or POST with a GraphQL query")
		}
	case Write, Destructive:
		if !slices.Contains(writeMethod, s.Method) {
			return errors.New("a write uses POST, PUT, PATCH or DELETE")
		}
		if s.Method == http.MethodDelete && s.Effect != Destructive {
			return errors.New("a DELETE route must declare effect destructive")
		}
		if _, taken := s.Schema.Properties["operation_id"]; taken {
			return errors.New("operation_id is reserved for the receipt; name the argument differently")
		}
	default:
		return errors.New("effect must be read, write or destructive")
	}
	if s.GraphQL != "" {
		kind := "mutation "
		if s.Effect == Read {
			kind = "query "
		}
		if s.Method != http.MethodPost || !validGraphQL(s.GraphQL, kind) || s.BodyRoot != "" {
			return fmt.Errorf("graphql must be one named %soperation sent with POST, without inline strings", kind)
		}
	}
	if err := s.validateMappings(); err != nil {
		return err
	}
	if s.Pagination != "" && (s.Pagination != "offset" || s.Effect != Read || s.Method != http.MethodGet) {
		return errors.New(`pagination accepts only "offset" on a GET read`)
	}
	return nil
}

func (s *RouteSpec) requiredString(name string) bool {
	return s.Schema.Properties[name].Type == "string" && slices.Contains(s.Schema.Required, name)
}

func (s *RouteSpec) validateMappings() error {
	var fanoutBound bool
	for _, segment := range strings.Split(s.Path, "/")[1:] {
		if match := placeholder.FindStringSubmatch(segment); match != nil {
			if s.Fanout != nil && match[1] == s.Fanout.Parameter {
				fanoutBound = true
			} else if !s.requiredString(match[1]) {
				return fmt.Errorf("path parameter %q must be a required string", match[1])
			}
		} else if strings.ContainsAny(segment, "{}") {
			return errors.New("a path parameter must fill a whole segment")
		}
	}
	if s.Fanout != nil && (!fanoutBound || s.Effect != Read || s.Method != http.MethodGet ||
		s.Fanout.MaxItems < 1 || s.Fanout.MaxItems > 50 || s.Pagination != "" ||
		!slices.Contains(s.Schema.Required, s.Fanout.Source)) {
		return errors.New("fanout needs a GET read, a path parameter, a required source and max_items from 1 to 50")
	}
	for _, fields := range []map[string]string{s.Query, s.Body} {
		for dest, source := range fields {
			if !wireKey.MatchString(dest) {
				return fmt.Errorf("invalid query or body field %q", dest)
			}
			if _, ok := s.Schema.Properties[source]; !ok {
				return fmt.Errorf("query or body field %q names undeclared argument %q", dest, source)
			}
		}
	}
	if s.BodyRoot != "" && !wireKey.MatchString(s.BodyRoot) || (s.BodyRoot != "" || len(s.Body) > 0) && s.Method == http.MethodGet {
		return errors.New("a GET request has no body, and body_root must be a field name")
	}
	if s.RawBody != "" && (s.Effect == Read || s.GraphQL != "" || len(s.Body) > 0 || s.BodyRoot != "" || !s.requiredString(s.RawBody)) {
		return errors.New("raw_body needs a write with one required string argument and no other body mapping")
	}
	for header, source := range s.Headers {
		if !slices.Contains([]string{"If-Match", "If-None-Match"}, header) || s.Schema.Properties[source].Type != "string" {
			return errors.New("headers can map only If-Match and If-None-Match from string arguments")
		}
	}
	return nil
}

// A catalog holds one named GraphQL operation. Strings and fragments belong in
// variables, so a document cannot hide a second operation.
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
