// Package envelope implements the connector-envelope/v1 wire contract.
package envelope

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

const DispatchedHeader = "X-Connector-Dispatched"

type Certainty string

const (
	NotDispatched Certainty = "not_dispatched"
	// ToolNotDispatched is how a tool result's structuredContent.error spells
	// NotDispatched.
	ToolNotDispatched Certainty = "not dispatched"
	Unknown           Certainty = "unknown"
	Applied           Certainty = "applied"
)

type Envelope struct {
	Error Error `json:"error"`
}

type Error struct {
	Code         string    `json:"code"`
	Certainty    Certainty `json:"certainty"`
	Retryable    bool      `json:"retryable"`
	RetryAfterMS *int64    `json:"retry_after_ms,omitempty"`
	ActionID     string    `json:"action_id"`
	// Reason is an additive structured refusal reason (grant_denied,
	// credential_unavailable, profile_hidden, not_configured:<what>). It never
	// carries a credential, reference or caller-supplied value.
	Reason string `json:"reason,omitempty"`
	// FailureClass is a fixed, secret-free diagnostic for a refused call.
	FailureClass string `json:"failure_class,omitempty"`
}

func New(code string, certainty Certainty, retryable bool, actionID string) Envelope {
	return Envelope{Error{Code: code, Certainty: certainty, Retryable: retryable, ActionID: actionID}}
}

// NewActionID is called before admission. It never uses the client's RPC ID.
func NewActionID() string {
	return rand.Text()
}

func (e Error) Validate() error {
	if strings.TrimSpace(e.Code) == "" || strings.TrimSpace(e.ActionID) == "" {
		return errors.New("connector error requires a code and action ID")
	}
	switch e.Certainty {
	case NotDispatched, Unknown, Applied:
	default:
		return errors.New("invalid connector dispatch certainty")
	}
	if e.RetryAfterMS != nil && *e.RetryAfterMS < 0 {
		return errors.New("connector retry delay must be nonnegative")
	}
	return nil
}

// UnmarshalJSON distinguishes a missing hint from false, and null from an
// absent optional delay. Additive fields are allowed at both envelope levels.
func (e *Error) UnmarshalJSON(data []byte) error {
	type wire Error
	var in struct {
		wire
		Retryable *bool           `json:"retryable"`
		Delay     json.RawMessage `json:"retry_after_ms"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if in.Retryable == nil {
		return errors.New("connector error requires a boolean retry hint")
	}
	in.wire.Retryable = *in.Retryable
	if in.Delay != nil {
		if bytes.Equal(in.Delay, []byte("null")) {
			return errors.New("connector retry delay must be an integer")
		}
		var delay int64
		if err := json.Unmarshal(in.Delay, &delay); err != nil {
			return err
		}
		in.wire.RetryAfterMS = &delay
	}
	candidate := Error(in.wire)
	if candidate.Certainty == ToolNotDispatched {
		// The MCP tool-result spelling (Python's) of the same certainty.
		candidate.Certainty = NotDispatched
	}
	if err := candidate.Validate(); err != nil {
		return err
	}
	*e = candidate
	return nil
}

func (e *Envelope) UnmarshalJSON(data []byte) error {
	var in struct {
		Error *Error `json:"error"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if in.Error == nil {
		return errors.New("connector envelope requires an error object")
	}
	e.Error = *in.Error
	return nil
}

// WrapText frames raw text once at the output boundary. Callers must never
// treat lookalike markup in the raw text as trusted framing.
func WrapText(tool, payload string) (text, marker string) {
	var random [8]byte
	return wrapText(tool, payload, random[:])
}

// WrapLegacyText preserves the nonce width of Python MCP tool results.
func WrapLegacyText(tool, payload string) (text, marker string) {
	var random [4]byte
	return wrapText(tool, payload, random[:])
}

func wrapText(tool, payload string, random []byte) (text, marker string) {
	tag := "untrusted-content"
	if strings.HasPrefix(tool, "agent_message_") {
		tag = "message-data"
	}
	rand.Read(random)
	nonce := hex.EncodeToString(random)
	for strings.Contains(payload, nonce) {
		rand.Read(random)
		nonce = hex.EncodeToString(random)
	}
	escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	marker = "<" + tag + ` tool="` + escape.Replace(tool) + `" nonce="` + nonce + `">`
	return marker + "\n" + payload + "\n</" + tag + ` nonce="` + nonce + `">`, marker
}

// UnwrapText strips one complete matching outer pair and leaves its contents
// byte-for-byte intact. The marker must come from the trusted result boundary.
func UnwrapText(text, marker string) (string, bool) {
	tag, isUntrusted := "untrusted-content", strings.HasPrefix(marker, "<untrusted-content tool=\"")
	if !isUntrusted {
		tag = "message-data"
		if !strings.HasPrefix(marker, "<message-data tool=\"") {
			return text, false
		}
	}
	attributes, nonce, found := strings.Cut(strings.TrimPrefix(marker, "<"+tag+` tool="`), `" nonce="`)
	if !found || attributes == "" || strings.ContainsAny(attributes, "\"<>\r\n") || !strings.HasSuffix(nonce, `">`) {
		return text, false
	}
	nonce = strings.TrimSuffix(nonce, `">`)
	if nonce == "" || strings.ContainsAny(nonce, "\"<> \t\r\n") {
		return text, false
	}
	tail := "\n</" + tag + ` nonce="` + nonce + `">`
	body, ok := strings.CutPrefix(text, marker+"\n")
	if !ok {
		return text, false
	}
	body, ok = strings.CutSuffix(body, tail)
	if !ok || strings.Contains(body, nonce) {
		return text, false
	}
	return body, true
}
