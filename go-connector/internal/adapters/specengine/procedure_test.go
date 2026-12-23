package specengine

import (
	"context"
	"testing"
	"time"
)

type recordingEffects struct {
	reserved, finished int
	outcome            Outcome
}

func (r *recordingEffects) Reserve(context.Context, Intent, string, string) (bool, error) {
	r.reserved++
	return true, nil
}
func (r *recordingEffects) Finish(_ context.Context, _ Intent, _ string, outcome Outcome) error {
	r.finished++
	r.outcome = outcome
	return nil
}

// A procedure that panics after its effect was reserved (here inside
// CommitLocal) must close that reservation as UNKNOWN before the panic
// travels on: an OBSERVED close would journal it Committed, and a replay
// with the same request_key would then never resend.
func TestPanicAfterReserveFinishesUnknown(t *testing.T) {
	effects := &recordingEffects{}
	e := &Engine{deps: Dependencies{Authorize: func(context.Context, Intent) error { return nil }, Effects: effects}}
	p := &provider{guard: func(context.Context, Intent) error { return nil },
		spec: ProviderSpec{ID: "fixture", Bounds: Bounds{Pages: 1, RequestsPerMinute: 10, RequestBytes: 1024, ResponseBytes: 1 << 20}}}
	r := &route{provider: p, procedure: func(_ context.Context, _ Intent, client *ProcedureClient) (any, error) {
		return nil, client.CommitLocal(func(context.Context) error { panic("store failed mid-commit") })
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	recovered := func() (p any) {
		defer func() { p = recover() }()
		e.invokeProcedure(ctx, r, Intent{Caller: "fixture", Route: "fixture_write", Effect: WriteSideEffect, Digest: "d"}, "req-1")
		return nil
	}()
	if recovered == nil {
		t.Fatal("the panic was swallowed; the dispatcher must still see it")
	}
	if effects.reserved != 1 || effects.finished != 1 || effects.outcome != Unknown {
		t.Fatalf("reserved %d finished %d outcome %q, want one UNKNOWN close", effects.reserved, effects.finished, effects.outcome)
	}
}
