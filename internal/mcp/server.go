// Package mcp serves the registered tools over the Model Context Protocol, by
// stdio or HTTP, after checking the caller and its current grants.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/version"
)

const (
	maxMessage = 1 << 20
	protocol   = "2025-11-25"

	// CallTimeout bounds one tool call on either transport. It leaves room for
	// the longest message wait and its final read.
	CallTimeout = 60 * time.Second
)

var toolName = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")

type Options struct {
	Policy *authority.Store
	// Hosts lists the host names, beside loopback, an HTTP request may address.
	Hosts []string
	// Origins lists the browser origins an HTTP request may come from.
	Origins []string
	// Log receives operator diagnostics. They never include a bearer.
	Log io.Writer
}

type Server struct {
	policy  *authority.Store
	hosts   map[string]bool
	origins map[string]bool
	tools   map[string]NativeTool

	// CallerFacts adds service state to the connector_capabilities reply.
	CallerFacts func() map[string]any
	// CompactByDefault groups tools for HTTP requests that do not choose.
	CompactByDefault bool
	// Routes holds the HTTP paths beside the MCP endpoint. The Host header is
	// checked before they run.
	Routes *http.ServeMux
	// Issued names the agent of a bearer that the OAuth login issued.
	Issued func(token string) (agent string, ok bool)
	// Challenge is the WWW-Authenticate header of a request without a valid bearer.
	Challenge string

	logMu    sync.Mutex
	log      io.Writer
	lastFail string
}

func New(options Options) *Server {
	s := &Server{policy: options.Policy, hosts: map[string]bool{}, origins: map[string]bool{},
		tools: map[string]NativeTool{}, log: options.Log, Routes: http.NewServeMux(), Challenge: "Bearer",
		Issued: func(string) (string, bool) { return "", false }}
	for _, host := range options.Hosts {
		s.hosts[strings.ToLower(host)] = true
	}
	for _, origin := range options.Origins {
		s.origins[origin] = true
	}
	return s
}

// reportPolicy tells the operator why every call is failing, once per cause.
func (s *Server) reportPolicy(err error) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if text := err.Error(); s.log != nil && text != s.lastFail {
		s.lastFail = text
		fmt.Fprintf(s.log, "collar: calls are refused until the access policy is fixed: %s\n", text)
	}
}

type authenticate func() (authority.Principal, error)

func (s *Server) authenticator(token string, loopback bool) authenticate {
	return func() (authority.Principal, error) {
		policy, err := s.policy.Current()
		if err != nil {
			s.reportPolicy(err)
			return authority.Principal{}, err
		}
		if agent, ok := s.Issued(token); ok {
			return policy.ActivePrincipal(agent, "oauth")
		}
		return policy.Authenticate(token, loopback)
	}
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int               `json:"code"`
	Message string            `json:"message"`
	Data    envelope.Envelope `json:"data"`
}

type outcome struct {
	wire *response
	// preflight reports that no tool ran.
	preflight  bool
	httpStatus int
}

func success(id json.RawMessage, result any) outcome {
	return outcome{wire: &response{JSONRPC: "2.0", ID: id, Result: result}}
}

func reject(id json.RawMessage, code int, message, actionID string) outcome {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return outcome{preflight: true, wire: &response{JSONRPC: "2.0", ID: id, Error: &rpcError{
		Code: code, Message: message, Data: envelope.New("CALL_REFUSED", envelope.NotDispatched, false, actionID),
	}}}
}

func validID(id json.RawMessage) bool {
	// An empty ID is a notification.
	return len(id) == 0 || id[0] == '"' || id[0] == '-' || (id[0] >= '0' && id[0] <= '9')
}

func decode(message []byte, actionID string) (request, outcome) {
	if !utf8.Valid(message) || !json.Valid(message) {
		failure := reject(nil, -32700, "Invalid JSON", actionID)
		failure.httpStatus = 400
		return request{}, failure
	}
	var req request
	if err := json.Unmarshal(message, &req); err != nil || req.JSONRPC != "2.0" ||
		strings.TrimSpace(req.Method) == "" || !validID(req.ID) {
		failure := reject(nil, -32600, "Invalid Request", actionID)
		failure.httpStatus = 400
		return request{}, failure
	}
	return req, outcome{}
}

func supportedVersion(version string) bool {
	switch version {
	case "2025-03-26", "2025-06-18", protocol:
		return true
	}
	return false
}

func (s *Server) dispatch(ctx context.Context, req request, principal authority.Principal, current authenticate, actionID string) outcome {
	if len(req.ID) == 0 {
		return outcome{} // JSON-RPC notifications do not receive a reply.
	}
	switch req.Method {
	case "initialize":
		var params struct {
			Version string `json:"protocolVersion"`
		}
		if json.Unmarshal(req.Params, &params) != nil || params.Version == "" {
			return reject(req.ID, -32602, "initialize requires protocolVersion", actionID)
		}
		if !supportedVersion(params.Version) {
			params.Version = protocol
		}
		return success(req.ID, map[string]any{
			"protocolVersion": params.Version,
			"serverInfo":      map[string]string{"name": "docking-collar", "title": "Docking Collar", "version": version.Version},
			"capabilities":    map[string]any{"tools": map[string]any{}},
		})
	case "ping":
		return success(req.ID, struct{}{})
	case "tools/list":
		var params struct {
			Cursor string `json:"cursor"`
		}
		if len(req.Params) > 0 && (json.Unmarshal(req.Params, &params) != nil || params.Cursor != "") {
			return reject(req.ID, -32602, "Invalid catalog cursor", actionID)
		}
		tools := s.visible(ctx, principal)
		if compactOf(ctx) {
			tools = routers(tools)
		}
		return success(req.ID, map[string]any{"tools": portable(tools)})
	case "prompts/list":
		return success(req.ID, map[string]any{"prompts": []any{}})
	case "resources/list":
		return success(req.ID, map[string]any{"resources": []any{}})
	case "resources/templates/list":
		return success(req.ID, map[string]any{"resourceTemplates": []any{}})
	case "tools/call":
		return s.call(ctx, req, principal, current, actionID)
	}
	return reject(req.ID, -32601, "Method not found", actionID)
}

func strictObject(data json.RawMessage, dst any) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("expected JSON object")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	// Tool argument structs use explicit JSON tags for their schema names.
	// encoding/json otherwise accepts case-insensitive matches for those names.
	argType := reflect.TypeOf(dst).Elem()
	for i := range argType.NumField() {
		name, _, _ := strings.Cut(argType.Field(i).Tag.Get("json"), ",")
		delete(object, name)
	}
	if len(object) != 0 {
		return errors.New("unexpected JSON object property")
	}
	return json.Unmarshal(data, dst)
}
