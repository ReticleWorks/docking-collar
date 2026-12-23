package remotemcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/specengine"
)

const protocol = "2025-11-25"

type session struct {
	endpoint specengine.Endpoint
	path     string
	headers  http.Header
	secret   string
	secrets  []string
	limit    int64
	id       int
}

func (s *session) initialize(ctx context.Context) error {
	var init struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
	}
	if err := s.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": protocol,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "docking-collar", "version": "go"},
	}, &init); err != nil {
		return err
	}
	switch init.ProtocolVersion {
	case protocol, "2025-06-18", "2025-03-26":
	default:
		return specengine.ErrUpstream
	}
	if !object(init.Capabilities["tools"]) {
		return specengine.ErrUpstream
	}
	s.headers.Set("MCP-Protocol-Version", init.ProtocolVersion)
	return s.rpc(ctx, "notifications/initialized", nil, nil)
}

func (s *session) rpc(ctx context.Context, method string, params any, result any) error {
	message := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		message["params"] = params
	}
	if result != nil {
		s.id++
		message["id"] = s.id
	}
	raw, err := json.Marshal(message)
	if err != nil || int64(len(raw)) > s.limit {
		return specengine.ErrInput
	}
	headers := s.headers.Clone()
	headers.Set("Accept", "application/json, text/event-stream")
	headers.Set("Content-Type", "application/json")
	reply, _, err := s.endpoint.Stream(ctx, http.MethodPost, s.path, nil, headers, raw, s.limit,
		func(reader io.Reader, reply http.Header, status int) error {
			if result == nil {
				data, err := io.ReadAll(reader)
				if err != nil || status != http.StatusAccepted || len(data) != 0 {
					return specengine.ErrUpstream
				}
				return nil
			}
			kind, _, err := mime.ParseMediaType(reply.Get("Content-Type"))
			if err != nil || status != http.StatusOK {
				return specengine.ErrUpstream
			}
			switch kind {
			case "text/event-stream":
				return s.events(reader, result)
			case "application/json":
				data, err := io.ReadAll(reader)
				if err != nil {
					return specengine.ErrUpstream
				}
				match, err := s.decode(data, result)
				if !match {
					return specengine.ErrUpstream
				}
				return err
			default:
				return specengine.ErrUpstream
			}
		})
	if err != nil {
		return err
	}
	// The Streamable HTTP server assigns the session on initialize. The
	// reference servers (the MCP Python SDK under FastMCP, which service
	// runs) repeat that header on every later reply, including the 202 to
	// notifications/initialized: a repeat of the assigned id is the same
	// session, while a new or different id is a server this session never
	// initialized with.
	ids := reply.Values("MCP-Session-Id")
	for _, other := range ids[min(1, len(ids)):] {
		if other != ids[0] {
			return specengine.ErrUpstream // two different sessions in one reply
		}
	}
	if id := reply.Get("MCP-Session-Id"); id != "" {
		current := s.headers.Get("MCP-Session-Id")
		switch {
		case !headerValue(id):
			return specengine.ErrUpstream
		case method == "initialize" && current == "":
			s.headers.Set("MCP-Session-Id", id)
		case id != current:
			return specengine.ErrUpstream
		}
	}
	return nil
}

// The shared transport bounds the total stream, including SSE comments and
// unsolicited notifications. We never reconnect or resume a tools/call.
func (s *session) events(reader io.Reader, result any) error {
	var event []byte
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), int(s.limit)+1)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			if len(event) > 0 {
				match, err := s.decode(event, result)
				if match {
					return err
				}
			}
			event = event[:0]
			continue
		}
		if payload, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			event = append(event, bytes.TrimPrefix(payload, []byte(" "))...)
			event = append(event, '\n')
		}
	}
	return specengine.ErrUpstream
}

func (s *session) decode(data []byte, result any) (bool, error) {
	var envelope struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &envelope) != nil || envelope.Version != "2.0" ||
		string(envelope.ID) != fmt.Sprint(s.id) {
		return false, specengine.ErrUpstream
	}
	value, err := specengine.DecodeJSON(envelope.Result)
	decoder := json.NewDecoder(bytes.NewReader(envelope.Result))
	decoder.UseNumber()
	if len(envelope.Error) > 0 || err != nil || s.containsSecret(value) || decoder.Decode(result) != nil {
		return true, specengine.ErrUpstream
	}
	return true, nil
}

func (s *session) containsSecret(value any) bool {
	for _, secret := range s.secrets {
		if specengine.ContainsCredential(value, secret) {
			return true
		}
	}
	return false
}

func (s *session) list(ctx context.Context, limit int, declared map[string]Rule) ([]Tool, error) {
	var result []Tool
	cursor := ""
	seen := make(map[string]bool)
	for page := 0; page < limit; page++ {
		var reply struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		if err := s.rpc(ctx, "tools/list", params, &reply); err != nil || reply.Tools == nil {
			return nil, specengine.ErrUpstream
		}
		for _, tool := range reply.Tools {
			if rule, keep := declared[tool.Name]; keep {
				if !object(tool.InputSchema) || seen[tool.Name] {
					return nil, specengine.ErrUpstream
				}
				seen[tool.Name] = true
				if rule.schema != nil {
					tool.InputSchema, tool.Description = rule.InputSchema, rule.Description
				}
				result = append(result, tool)
			}
		}
		if reply.NextCursor == "" {
			return result, nil
		}
		if reply.NextCursor == cursor || len(reply.NextCursor) > 4096 {
			return nil, specengine.ErrUpstream
		}
		cursor = reply.NextCursor
	}
	return nil, specengine.ErrUpstream
}

func (s *session) call(ctx context.Context, upstream string, args map[string]any) (map[string]any, error) {
	var reply map[string]any
	if err := s.rpc(ctx, "tools/call", map[string]any{"name": upstream, "arguments": args}, &reply); err != nil {
		return nil, err
	}
	if value, ok := reply["isError"]; ok && value != false {
		return nil, specengine.ErrUpstream
	}
	if blocks, ok := reply["content"].([]any); !ok || blocks == nil {
		return nil, specengine.ErrUpstream
	}
	return reply, nil
}

func (s *session) close(ctx context.Context) {
	if s.headers.Get("MCP-Session-Id") == "" || ctx.Err() != nil {
		return
	}
	// The provider can reject DELETE for a non-terminable session.
	_, _, _, _ = s.endpoint.Exchange(ctx, http.MethodDelete, s.path, nil, s.headers, nil, s.limit)
}
