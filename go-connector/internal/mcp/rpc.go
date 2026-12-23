// Package mcp serves the Connector's supported tools over MCP.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

const (
	maxMessage = 1 << 20
	protocol   = "2025-11-25"
)

var null = json.RawMessage("null")

type Server struct {
	ServerName     string
	ObserveFailure func(tool, code string)
	// ObserveDispatch records a failure that happened before a registered
	// tool took over, with the bounded name of the tool that was requested
	// (a registered name, "unregistered" or "malformed"). When nil,
	// ObserveFailure("dispatch", code) is used.
	ObserveDispatch func(requested, code string)
	// ObserveSuccess closes any open failed-call streak. It
	// fires once per tools/call that completes without an envelope problem.
	ObserveSuccess func()
	// Capabilities adds serving facts to connector_capabilities (optional).
	Capabilities CapabilityFacts
	// CallerFacts adds caller-scoped observations to the ordinary capabilities reply.
	CallerFacts func(context.Context, authority.Principal, string, bool) map[string]any
	// EnforceLocalPolicy checks operation ceilings on each request.
	EnforceLocalPolicy bool
	policy             authority.Store
	origins            map[string]bool
	receipts           receipts
	native             nativeRegistry
}

func New(policy string, origins []string) *Server {
	s := &Server{policy: authority.Store{Filename: policy}, origins: make(map[string]bool)}
	for _, origin := range origins {
		s.origins[origin] = true
	}
	return s
}

type authenticate func() (authority.Principal, error)

func (s *Server) authenticator(ctx context.Context, token string, loopback bool) authenticate {
	return func() (authority.Principal, error) {
		started := time.Now()
		p, err := s.policy.Current()
		if t := timings(ctx); t != nil {
			t.Policy += elapsedMS(started)
		}
		if err != nil {
			return authority.Principal{}, err
		}
		started = time.Now()
		principal, err := p.Authenticate(token, loopback)
		if t := timings(ctx); t != nil {
			t.Auth += elapsedMS(started)
		}
		return principal, err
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
	wire       *response
	preflight  bool
	httpStatus int
	problem    *envelope.Error
}

func success(id json.RawMessage, result any) outcome {
	return outcome{wire: &response{JSONRPC: "2.0", ID: id, Result: result}}
}

func reject(id json.RawMessage, code int, message string, actionID string) outcome {
	if len(id) == 0 {
		id = null
	}
	return outcome{wire: &response{
		JSONRPC: "2.0", ID: id, Error: &rpcError{
			Code: code, Message: message, Data: envelope.New("CALL_REFUSED", envelope.NotDispatched, false, actionID),
		},
	}, preflight: true}
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true // notification
	}
	return id[0] == '"' || id[0] == '-' || (id[0] >= '0' && id[0] <= '9')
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
	default:
		return false
	}
}

func (s *Server) dispatch(ctx context.Context, req request, principal authority.Principal, current authenticate, actionID string) outcome {
	if len(req.ID) == 0 {
		return outcome{} // JSON-RPC notifications do not receive a reply.
	}
	if bound := principal.Row.PolicyProfile; bound != "" {
		if profile := profileOf(ctx); profile != "" && profile != bound {
			return reject(req.ID, -32001, "PROFILE_GRANT_REFUSED", actionID)
		}
		ctx = context.WithValue(ctx, profileKey{}, bound)
	}
	original := current
	current = func() (authority.Principal, error) {
		latest, err := original()
		if err == nil && latest.Row.PolicyProfile != principal.Row.PolicyProfile {
			return authority.Principal{}, authority.ErrRefused
		}
		return latest, err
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
		name := s.ServerName
		if name == "" {
			name = "docking-collar"
		}
		return success(req.ID, map[string]any{
			"protocolVersion": params.Version,
			"serverInfo":      map[string]string{"name": name, "version": "0.1.0-dev"},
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
		if compactActive(ctx, principal) { // compact discovery: grant-derived routers over the same granted listing
			return success(req.ID, map[string]any{"tools": s.compactTools(ctx, principal, profileOf(ctx))})
		}
		return success(req.ID, map[string]any{"tools": s.tools(ctx, principal, profileOf(ctx))})
	case "server/discover":
		if compactActive(ctx, principal) {
			return success(req.ID, map[string]any{"tools": s.compactTools(ctx, principal, profileOf(ctx)), "prompts": []any{}, "resources": []any{}})
		}
		return success(req.ID, map[string]any{"tools": s.tools(ctx, principal, profileOf(ctx)), "prompts": []any{}, "resources": []any{}})
	case "prompts/list":
		return success(req.ID, map[string]any{"prompts": []any{}})
	case "resources/list":
		return success(req.ID, map[string]any{"resources": []any{}})
	case "resources/templates/list":
		return success(req.ID, map[string]any{"resourceTemplates": []any{}})
	case "tools/call":
		return s.call(ctx, req, principal, current, actionID)
	default:
		return reject(req.ID, -32601, "Method not found", actionID)
	}
}

type tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema any             `json:"inputSchema"`
	Annotations map[string]bool `json:"annotations,omitempty"`
}

const (
	receiptsTool = "connector_action_receipts"
)

const (
	malformedRequest    = "malformed"
	unregisteredRequest = "unregistered"
)

// requestedLabel bounds a caller-supplied tool name for telemetry: only a
// name this server owns is kept, so a caller cannot choose a label.
func (s *Server) requestedLabel(ctx context.Context, name string) string {
	if !toolName.MatchString(name) {
		return malformedRequest
	}
	if _, ok := s.nativeTool(ctx, name); ok || s.builtinName(name) {
		return name
	}
	return unregisteredRequest
}

var toolName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func (s *Server) tools(ctx context.Context, principal authority.Principal, profile string) []tool {
	tools := []tool{{receiptsTool, "Look up a recent failed tool call by its action ID.",
		json.RawMessage(`{"type":"object","properties":{"action_id":{"type":"string"}},"required":["action_id"],"additionalProperties":false}`),
		map[string]bool{"readOnlyHint": true, "openWorldHint": false}}}
	if _, native := s.nativeTool(ctx, receiptsTool); native {
		tools = nil
	}
	return sanitizeTools(append(s.catalog(principal, profile, tools), s.nativeTools(ctx, principal, profile)...))
}

func (s *Server) call(ctx context.Context, req request, principal authority.Principal, current authenticate, actionID string) (result outcome) {
	params, err := parseCall(req.Params)
	// Only emit a registered name, never an arbitrary caller-supplied label.
	observed := "dispatch"
	requested := malformedRequest
	if err == nil {
		requested = s.requestedLabel(ctx, params.Name)
	}
	policyGate := false
	if s.ObserveFailure != nil || s.ObserveSuccess != nil {
		defer func() {
			if result.problem == nil && s.ObserveSuccess != nil {
				s.ObserveSuccess()
			}
			if result.problem != nil {
				code := result.problem.Code
				if policyGate {
					code = "POLICY_DENIED"
				}
				// The structured refusal reason (never a value) rides with
				// the code, e.g. CALL_REFUSED:credential_unavailable.
				if result.problem.FailureClass != "" {
					code += ":" + result.problem.FailureClass
				} else if result.problem.Reason != "" {
					code += ":" + result.problem.Reason
				}
				if observed == "dispatch" && s.ObserveDispatch != nil {
					s.ObserveDispatch(requested, code)
				} else {
					s.ObserveFailure(observed, code)
				}
			}
		}()
	}
	refused := func(message string) outcome {
		return toolError(req.ID, message, envelope.New("CALL_REFUSED", envelope.NotDispatched, false, actionID))
	}
	if err != nil {
		return refused("Invalid tool name or arguments.")
	}
	if visible, ok := ctx.Value(controlVisibility{}).(func(string, json.RawMessage) bool); ok && !visible(params.Name, params.Args) {
		policyGate = true
		if hidden, ok := ctx.Value(profileHintKey{}).(func(string, json.RawMessage) bool); ok && hidden(params.Name, params.Args) {
			problem := envelope.New("CALL_REFUSED", envelope.NotDispatched, false, actionID)
			problem.Error.Reason = "profile_hidden"
			return toolError(req.ID, fmt.Sprintf("Tool hidden by the active tool profile %q: your grant allows %s, but this profile does not include it. "+
				"Select a profile that includes it: the X-Agent-Profile request header, "+
				"or the row's policy_profile (none of them set means every granted tool).", profileOf(ctx), params.Name), problem)
		}
		return refused("Tool unavailable under current authority.")
	}
	profile := profileOf(ctx)
	registered, isRegistered := s.nativeTool(ctx, params.Name)
	if isRegistered {
		observed = registered.Name
		if !registered.Allow(principal, profile) || ctx.Value(asyncKey{}) == true ||
			!registered.matches(params.Args) {
			policyGate = true
			return refused("Tool unavailable under this profile or response mode.")
		}
		if s.EnforceLocalPolicy {
			canonical := registered.Name
			if registered.AuthorizeAs != nil {
				canonical = registered.AuthorizeAs(params.Args)
			}
			if !s.permitsLocalTool(principal, profile, canonical) {
				policyGate = true
				return refused("Tool unavailable under current authority.")
			}
			authenticateCaller := current
			current = func() (authority.Principal, error) {
				latest, err := authenticateCaller()
				if err != nil || latest.Identity != principal.Identity ||
					!s.permitsLocalTool(latest, profile, canonical) {
					return authority.Principal{}, authority.ErrRefused
				}
				return latest, nil
			}
		}
		result := safeHandle(ctx, registered, NativeCall{params.Args, principal, profile, actionID, current})
		name := params.Name
		if toolName.MatchString(result.ResultTool) {
			name = result.ResultTool
		}
		if result.Problem != nil {
			if result.LegacyRead {
				return legacyReadError(req.ID, name, result.Message, *result.Problem)
			}
			reply := toolError(req.ID, result.Message, *result.Problem)
			value := reply.wire.Result.(toolResult)
			value.Content[0].Text, value.Meta = markedNativeText(name, result.Message)
			reply.wire.Result = value
			return reply
		}
		if result.Text != nil {
			value, marker := envelope.WrapText(name, *result.Text)
			var structured any
			if result.StructuredText {
				structured = map[string]string{"result": value}
			}
			return success(req.ID, toolResult{Content: []textBlock{{"text", value}}, Structured: structured,
				Meta: map[string]any{"_untrusted": marker}})
		}
		if result.LegacyRead {
			return toolSuccessWithMarker(req.ID, name, result.Value, result.External, actionID, envelope.WrapLegacyText)
		}
		reply := toolSuccess(req.ID, name, result.Value, result.External, actionID)
		if result.Observation != nil && reply.problem == nil {
			wire := reply.wire.Result.(toolResult)
			wire.Meta["observation"] = result.Observation
			reply.wire.Result = wire
		}
		return reply
	}
	if !permits(profile, params.Name) {
		return refused("PROFILE_GRANT_REFUSED")
	}
	if !s.permitsLocalTool(principal, profile, params.Name) {
		policyGate = true
		return refused("Tool unavailable under current authority.")
	}
	switch params.Name {
	case "describe_tool":
		return s.describe(ctx, req.ID, params.Args, principal, profile, actionID, refused)
	case capabilitiesTool:
		return s.capabilities(ctx, req.ID, params.Args, principal, profile, actionID, refused)
	case bootstrapTool:
		return s.bootstrap(ctx, req, params.Args, principal, current, actionID, refused)
	case "connector_batch":
		return s.batch(ctx, req, params.Args, principal, current, actionID, refused)
	}
	defer func() {
		if params.Name != receiptsTool && result.problem != nil {
			s.receipts.put(principal.Identity, params.Name, *result.problem)
		}
	}()
	if params.Name == receiptsTool {
		var args struct {
			ActionID string `json:"action_id"`
		}
		if strictObject(params.Args, &args) != nil || len(args.ActionID) == 0 || len(args.ActionID) > 128 {
			return refused("Provide an action ID to look up a recent tool failure.")
		}
		return toolSuccess(req.ID, receiptsTool, s.receipts.find(principal.Identity, args.ActionID), false, actionID)
	}
	return refused("Tool is unavailable to this caller.")
}

func (s *Server) builtinName(name string) bool {
	switch name {
	case "ping", "describe_tool", "call_tool", "connector_batch", receiptsTool, capabilitiesTool, bootstrapTool:
		return true
	}
	return false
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

type toolResult struct {
	Content    []textBlock    `json:"content"`
	Structured any            `json:"structuredContent"`
	Meta       map[string]any `json:"_meta,omitempty"`
	IsError    bool           `json:"isError"`
}

// MarshalJSON never emits "structuredContent": null. MCP clients validate
// structuredContent as an object (Gateway, Worker and Claude reject null), so
// an absent value is omitted and a non-object value is wrapped as
// {"result": value}, the shape FastMCP gives a non-object tool return.
func (r toolResult) MarshalJSON() ([]byte, error) {
	type wire struct {
		Content    []textBlock    `json:"content"`
		Structured any            `json:"structuredContent,omitempty"`
		Meta       map[string]any `json:"_meta,omitempty"`
		IsError    bool           `json:"isError"`
	}
	structured, err := structuredObject(r.Structured)
	if err != nil {
		return nil, err
	}
	return json.Marshal(wire{r.Content, structured, r.Meta, r.IsError})
}

func structuredObject(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	raw := bytes.TrimSpace(buffer.Bytes())
	switch {
	case bytes.Equal(raw, []byte("null")):
		return nil, nil
	case len(raw) > 0 && raw[0] == '{':
		return json.RawMessage(raw), nil
	default:
		return map[string]json.RawMessage{"result": raw}, nil
	}
}

type textBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func toolError(id json.RawMessage, message string, problem envelope.Envelope) outcome {
	structured := toolEnvelope(problem)
	if message != "" {
		// The refusal reason the content text already carries, so a client
		// that reads only structuredContent (connector-cli) can state it.
		// The whole reply is redacted at disclosure.
		structured["error"].(map[string]any)["message"] = message
	}
	result := success(id, toolResult{Content: []textBlock{{"text", message}}, Structured: structured, IsError: true})
	result.preflight = problem.Error.Certainty == envelope.NotDispatched
	result.problem = &problem.Error
	return result
}

// toolEnvelope is the tool-result form of a refusal. Python writes
// certainty "not dispatched" (with a space) in structuredContent.error, and
// clients such as connector-cli read a refusal from exactly that value; the
// HTTP connector-envelope/v1 keeps "not_dispatched".
func toolEnvelope(problem envelope.Envelope) map[string]any {
	e := problem.Error
	certainty := e.Certainty
	if certainty == envelope.NotDispatched {
		certainty = envelope.ToolNotDispatched
	}
	wire := map[string]any{"code": e.Code, "certainty": certainty, "retryable": e.Retryable, "action_id": e.ActionID}
	if e.RetryAfterMS != nil {
		wire["retry_after_ms"] = *e.RetryAfterMS
	}
	if e.FailureClass != "" && e.Code != "OUTCOME_UNKNOWN" {
		wire["failure_class"] = e.FailureClass
	}
	return map[string]any{"error": wire}
}

func legacyReadError(id json.RawMessage, name, reason string, problem envelope.Envelope) outcome {
	const next = "Review the reason and correct the request or permissions before retrying."
	const limit, truncation = 2000, "...[truncated]"
	if chars := []rune(reason); len(chars) > limit {
		reason = string(chars[:limit-len(truncation)]) + truncation
	}
	certainty := string(problem.Error.Certainty)
	if problem.Error.Certainty == envelope.NotDispatched {
		certainty = "not dispatched"
	}
	summary := problem.Error.Code + ": " + strings.Join(strings.Fields(reason), " ") + " Next: " + next
	text, marker := envelope.WrapLegacyText(name, summary)
	wire := toolResult{
		Content: []textBlock{{"text", text}}, IsError: true, Meta: map[string]any{"_untrusted": marker},
		Structured: map[string]any{
			"_untrusted": marker,
			"error": map[string]string{
				"code": problem.Error.Code, "what_happened": "Tool call did not complete successfully.",
				"why": reason, "next_action": next, "phase": "dispatch", "certainty": certainty,
				"repeat_safety": "read retry", "action_id": problem.Error.ActionID,
			},
		},
	}
	reply := toolError(id, summary, problem)
	reply.wire.Result = wire
	return reply
}

func nativeMarkerKey(name string) string {
	if strings.HasPrefix(name, "agent_message_") {
		return "_message_data"
	}
	return "_untrusted"
}

func markedNativeText(name, value string) (string, map[string]any) {
	text, marker := envelope.WrapText(name, value)
	return text, map[string]any{nativeMarkerKey(name): marker}
}

func toolSuccess(id json.RawMessage, name string, payload any, external bool, actionID string) outcome {
	return toolSuccessWithMarker(id, name, payload, external, actionID, envelope.WrapText)
}

func toolSuccessWithMarker(id json.RawMessage, name string, payload any, external bool, actionID string, wrap func(string, string) (string, string)) outcome {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return toolError(id, "Unable to encode tool response", envelope.New("CALL_FAILED", envelope.Unknown, false, actionID))
	}
	data := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	text, marker := wrap(name, string(data))
	markerKey := nativeMarkerKey(name)
	meta := map[string]any{markerKey: marker}
	if external {
		var fields map[string]json.RawMessage
		// A nil payload encodes to null, which unmarshals without error into
		// a nil map.
		if json.Unmarshal(data, &fields) == nil && fields != nil {
			fields[markerKey], _ = json.Marshal(marker)
			payload = fields
		}
	}
	return success(id, toolResult{Content: []textBlock{{"text", text}}, Structured: payload, Meta: meta})
}

// nativePanicMessage is the fixed text an unexpected handler panic returns.
// It names no argument, path or panic value: those can carry caller data or
// credentials.
const nativePanicMessage = "The tool failed unexpectedly inside the Connector. Its outcome is UNKNOWN; read the action receipt before retrying."

// safeHandle runs one native handler and returns a structured failure after a panic.
func safeHandle(ctx context.Context, tool NativeTool, call NativeCall) (result NativeResult) {
	defer func() {
		if recovered := recover(); recovered != nil {
			// The panic type and stack go to the server log only, never to
			// the caller.
			fmt.Fprintf(os.Stderr, "connector: native tool %s panicked (%T); returned CALL_FAILED\n%s", tool.Name, recovered, debug.Stack())
			problem := envelope.New("CALL_FAILED", envelope.Unknown, false, call.ActionID)
			result = NativeResult{Problem: &problem, Message: nativePanicMessage}
		}
	}()
	return tool.Handle(ctx, call)
}
