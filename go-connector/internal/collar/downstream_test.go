package collar

import (
	"strings"
	"testing"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

func TestDownstreamFailureWithoutReceiptReadback(t *testing.T) {
	journal, err := audit.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	receipt := audit.Receipt{ID: "test-write", Actor: "fixture", Tool: "fixture_write", Digest: strings.Repeat("a", 64)}
	if reserved, err := journal.Reserve(t.Context(), receipt); err != nil || !reserved {
		t.Fatalf("failed to persist fixture receipt: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	result := downstreamFailure(t.Context(), journal, receipt.Actor, receipt.ID, false)
	if result.Problem == nil || result.Problem.Error.Certainty != envelope.Unknown {
		t.Fatalf("a write with unavailable receipt readback did not return unknown: %+v", result.Problem)
	}
}
