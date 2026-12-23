package mcp

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
)

// a dispatch-stage failure names the bounded requested tool,
// never a caller-chosen label, so "dispatch CALL_*" is attributable.
func TestDispatchFailureCarriesBoundedRequestedTool(t *testing.T) {
	s := New("", nil)
	var mu sync.Mutex
	type seen struct{ requested, code string }
	var got []seen
	s.ObserveFailure = func(tool, code string) { t.Fatalf("a dispatch-stage failure used the generic hook: %s %s", tool, code) }
	s.ObserveDispatch = func(requested, code string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, seen{requested, code})
	}
	current := func() (authority.Principal, error) { return authority.Principal{}, nil }
	call := func(params string) {
		t.Helper()
		out := s.call(context.Background(), request{ID: json.RawMessage("1"), Params: json.RawMessage(params)}, authority.Principal{}, current, "action-1")
		if out.problem == nil {
			t.Fatalf("%s: expected a refusal", params)
		}
	}
	call(`{"name":"describe_tool_that_is_not_real_but_looks_like_x9f3k2secretvalue","arguments":{}}`)
	call(`{"name":"bad name with spaces","arguments":{}}`)
	call(`{"name":"call_tool","arguments":{"name":"connector_capabilities","arguments":{"bad":true}}}`)
	want := []seen{{unregisteredRequest, "CALL_REFUSED"}, {malformedRequest, "CALL_REFUSED"}, {"connector_capabilities", "CALL_REFUSED"}}
	if len(got) != len(want) {
		t.Fatalf("observed %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event %d: %v, want %v", i, got[i], want[i])
		}
	}
}
