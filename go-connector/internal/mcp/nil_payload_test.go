package mcp

import (
	"encoding/json"
	"testing"
)

// A previous version panicked (assignment to entry in nil map) when an
// external tool result was nil: null unmarshals without error into a nil map.
func TestExternalNilPayloadDoesNotPanic(t *testing.T) {
	wrap := func(name, text string) (string, string) { return text, "<untrusted-content tool=\"" + name + "\">" }
	out := toolSuccessWithMarker(json.RawMessage("1"), "fixture_tool", nil, true, "action-1", wrap)
	if out.problem != nil {
		t.Fatalf("nil external payload: %+v", out.problem)
	}
}
