package mcp

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/envelope"
)

// Annotations keeps false hints on the wire.
type Annotations struct {
	ReadOnly    bool `json:"readOnlyHint"`
	Destructive bool `json:"destructiveHint"`
	Idempotent  bool `json:"idempotentHint"`
	OpenWorld   bool `json:"openWorldHint"`
}

type tool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema any         `json:"inputSchema"`
	Annotations Annotations `json:"annotations"`
	family      Family
}

type textBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content    []textBlock
	Structured any
	Meta       map[string]any
	IsError    bool
}

// MarshalJSON never emits a null or non-object structuredContent, because MCP
// clients validate it as an object. An absent value is omitted and any other
// value is wrapped as {"result": value}.
func (r toolResult) MarshalJSON() ([]byte, error) {
	structured, err := structuredObject(r.Structured)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Content    []textBlock    `json:"content"`
		Structured any            `json:"structuredContent,omitempty"`
		Meta       map[string]any `json:"_meta,omitempty"`
		IsError    bool           `json:"isError"`
	}{r.Content, structured, r.Meta, r.IsError})
}

func structuredObject(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	raw, err := encode(value)
	if err != nil || bytes.Equal(raw, []byte("null")) {
		return nil, err
	}
	if raw[0] == '{' {
		return json.RawMessage(raw), nil
	}
	return map[string]json.RawMessage{"result": raw}, nil
}

func encode(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(value)
	return bytes.TrimSpace(buffer.Bytes()), err
}

func toolError(id json.RawMessage, message string, problem envelope.Envelope) outcome {
	e := problem.Error
	// The error repeats the message, for a client that reads only
	// structuredContent. MCP tool results spell the certainty with a space.
	certainty := strings.ReplaceAll(string(e.Certainty), "_", " ")
	result := success(id, toolResult{Content: []textBlock{{"text", message}}, IsError: true,
		Structured: map[string]any{"error": map[string]any{"code": e.Code, "message": message,
			"certainty": certainty, "retryable": e.Retryable, "action_id": e.ActionID}}})
	result.preflight = e.Certainty == envelope.NotDispatched
	return result
}

// markedError frames a handler's message, which can quote outside data.
func markedError(id json.RawMessage, name, message string, problem envelope.Envelope) outcome {
	reply := toolError(id, message, problem)
	value := reply.wire.Result.(toolResult)
	text, marker := envelope.WrapText(name, message)
	value.Content[0].Text, value.Meta = text, map[string]any{markerKey(name): marker}
	reply.wire.Result = value
	return reply
}

func markerKey(name string) string {
	if strings.HasPrefix(name, "agent_message_") {
		return "_message_data"
	}
	return "_untrusted"
}

func toolSuccess(id json.RawMessage, name string, payload any, external bool, actionID string) outcome {
	data, err := encode(payload)
	if err != nil {
		return toolError(id, "The tool returned a value that cannot be encoded.", envelope.New("CALL_FAILED", envelope.Unknown, false, actionID))
	}
	text, marker := envelope.WrapText(name, string(data))
	key := markerKey(name)
	if external {
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) == nil && fields != nil { // null decodes to a nil map
			fields[key], _ = json.Marshal(marker)
			payload = fields
		}
	}
	return success(id, toolResult{Content: []textBlock{{"text", text}}, Structured: payload, Meta: map[string]any{key: marker}})
}
