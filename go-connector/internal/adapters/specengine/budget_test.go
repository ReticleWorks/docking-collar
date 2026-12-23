package specengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type countingTransport struct{ calls atomic.Int64 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
}

type refusingEffects struct{}

func (refusingEffects) Reserve(context.Context, Intent, string, string) (bool, error) {
	return false, ErrDenied
}
func (refusingEffects) Finish(context.Context, Intent, string, Outcome) error { return nil }

func TestRefusedProcedureCallsDoNotSpendTheProviderBudget(t *testing.T) {
	transport := &countingTransport{}
	endpoint, err := NewEndpoint("https://provider.example.test", transport, false)
	if err != nil {
		t.Fatal(err)
	}
	var allow atomic.Bool
	e := &Engine{deps: Dependencies{
		Authorize: func(context.Context, Intent) error {
			if allow.Load() {
				return nil
			}
			return ErrDenied
		},
		Effects: refusingEffects{},
	}}
	p := &provider{endpoint: endpoint, guard: func(context.Context, Intent) error { return nil },
		spec: ProviderSpec{ID: "fixture", Bounds: Bounds{Pages: 50, RequestsPerMinute: 2, RequestBytes: 1024, ResponseBytes: 1 << 20}}}
	r := &route{provider: p}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := func(effect Effect) *ProcedureClient {
		return &ProcedureClient{ctx: ctx, engine: e, route: r, requestID: "req-1", remaining: 1 << 20,
			intent: Intent{Caller: "fixture", Route: "fixture_read", Effect: effect, Digest: "d"}}
	}
	for range 10 {
		if _, _, _, err := client(Read).Read("/fixture", nil); err != ErrDenied {
			t.Fatalf("refused read: %v, want ErrDenied", err)
		}
	}
	allow.Store(true)
	// A write the journal refuses to reserve never reaches the provider and
	// returns its budget.
	for range 5 {
		if _, _, _, err := client(WriteSideEffect).Write(http.MethodPost, "/fixture", nil, "", []byte("{}")); err != ErrUnknown {
			t.Fatalf("unreserved write: %v, want ErrUnknown", err)
		}
	}
	if transport.calls.Load() != 0 {
		t.Fatalf("refused calls reached the provider %d times", transport.calls.Load())
	}
	for i := range 2 {
		if _, _, _, err := client(Read).Read("/fixture", nil); err != nil {
			t.Fatalf("authorized read %d after refusals: %v (budget drained by refused calls)", i, err)
		}
	}
	if _, _, _, err := client(Read).Read("/fixture", nil); err != ErrRate {
		t.Fatalf("third read in the minute: %v, want ErrRate", err)
	}
}
