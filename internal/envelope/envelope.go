// Package envelope defines how a refusal or failure is reported, and how text
// from outside the server is marked as data.
package envelope

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// DispatchedHeader is "false" on an HTTP response when no tool ran.
const DispatchedHeader = "X-Connector-Dispatched"

type Certainty string

const (
	NotDispatched Certainty = "not_dispatched"
	Unknown       Certainty = "unknown"
)

type Envelope struct {
	Error Error `json:"error"`
}

type Error struct {
	Code      string    `json:"code"`
	Message   string    `json:"message,omitempty"`
	Certainty Certainty `json:"certainty"`
	Retryable bool      `json:"retryable"`
	ActionID  string    `json:"action_id"`
}

func New(code string, certainty Certainty, retryable bool, actionID string) Envelope {
	return Envelope{Error{Code: code, Certainty: certainty, Retryable: retryable, ActionID: actionID}}
}

// NewActionID is called before admission. It never uses the client's RPC ID.
func NewActionID() string { return rand.Text() }

// WrapText frames raw text once at the output boundary. Callers must never
// treat lookalike markup in the raw text as trusted framing.
func WrapText(tool, payload string) (text, marker string) {
	tag := "untrusted-content"
	if strings.HasPrefix(tool, "agent_message_") {
		tag = "message-data"
	}
	nonce := newNonce()
	for strings.Contains(payload, nonce) {
		nonce = newNonce()
	}
	escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	marker = "<" + tag + ` tool="` + escape.Replace(tool) + `" nonce="` + nonce + `">`
	return marker + "\n" + payload + "\n</" + tag + ` nonce="` + nonce + `">`, marker
}

func newNonce() string {
	var random [8]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}
