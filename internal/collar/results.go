package collar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ReticleWorks/docking-collar/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
)

// denial is a missing grant. Its text names the policy entry to add.
type denial string

func (d denial) Error() string { return string(d) }

func deny(format string, args ...any) error { return denial(fmt.Sprintf(format, args...)) }

func problem(id, code string, certainty envelope.Certainty, retryable bool, message string) mcp.NativeResult {
	report := envelope.New(code, certainty, retryable, id)
	return mcp.NativeResult{Problem: &report, Message: message}
}

func refused(id, message string) mcp.NativeResult {
	return problem(id, "CALL_REFUSED", envelope.NotDispatched, false, message)
}

func invalid(id string, err error) mcp.NativeResult {
	return refused(id, "Invalid arguments: "+err.Error()+". Check the tool input schema.")
}

func busy(id string) mcp.NativeResult {
	return problem(id, "CALL_RETRY", envelope.NotDispatched, true, "Another write holds the folder or the receipt store. Nothing changed. Try again.")
}

func unknown(id string) mcp.NativeResult {
	return problem(id, "OUTCOME_UNKNOWN", envelope.Unknown, false,
		"The write may have taken effect. Read its receipt with connector_action_receipts and check the target before you retry.")
}

// maxOperationID keeps a caller's own identifier within a receipt field.
const maxOperationID = 160

// write is one attempted change and its receipt.
type write struct {
	app     *application
	journal *audit.Local
	receipt audit.Receipt
	// started reports that this call reserved the receipt.
	started bool
	// failure is why no receipt could be reserved.
	failure error
}

var errRepeated = errors.New("the operation_id already has a receipt")

// newWrite takes operation_id out of the arguments. A repeat of the same call
// with the same operation_id finds the first receipt instead of running again.
func (a *application) newWrite(call mcp.NativeCall, journal *audit.Local, tool string) (*write, json.RawMessage, error) {
	if !specengine.UniqueJSON(call.Arguments) {
		return nil, nil, errors.New("the arguments must be one JSON object without repeated fields")
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(call.Arguments, &args); err != nil || args == nil {
		return nil, nil, errors.New("the arguments must be a JSON object")
	}
	id := call.ActionID
	if raw, ok := args["operation_id"]; ok {
		var operation string
		if json.Unmarshal(raw, &operation) != nil || operation == "" || len(operation) > maxOperationID {
			return nil, nil, fmt.Errorf("operation_id must be a string of 1 to %d bytes", maxOperationID)
		}
		id = digest(call.Principal.Identity, operation)
		delete(args, "operation_id")
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, nil, err
	}
	w := &write{app: a, journal: journal, receipt: audit.Receipt{ID: id, Actor: call.Principal.Identity, Tool: tool,
		Digest: digest(tool, args)}}
	return w, raw, nil
}

// digest hashes a deterministic JSON encoding, which keeps field boundaries and
// types, so two different calls cannot share a digest.
func digest(parts ...any) string {
	raw, err := json.Marshal(parts)
	if err != nil {
		panic(err) // every part is a string or decoded JSON
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (w *write) reserve(ctx context.Context) error {
	started, err := w.journal.Reserve(ctx, w.receipt)
	if err == nil && !started {
		err = errRepeated
	}
	w.started, w.failure = err == nil, err
	return err
}

func (w *write) finish(ctx context.Context, state audit.Outcome) error {
	err := w.journal.Finish(context.WithoutCancel(ctx), w.receipt, state)
	if err != nil {
		w.app.unsaved(w.receipt, err)
	}
	return err
}

// denied records a refused write under the ID that the caller sees. It keeps an
// operation_id free, so the call can be repeated after the policy changes. It
// hashes the arguments as they came, because they may be invalid too.
func (a *application) denied(call mcp.NativeCall, journal *audit.Local, tool string) {
	receipt := audit.Receipt{ID: call.ActionID, Actor: call.Principal.Identity, Tool: tool, Digest: digest(tool, string(call.Arguments))}
	if err := journal.Record(receipt, audit.Refused); err != nil {
		a.unsaved(receipt, err) // the refusal stands
	}
}

// unsaved tells the operator that the store lacks a receipt.
func (a *application) unsaved(receipt audit.Receipt, err error) {
	fmt.Fprintf(a.log, "collar: the receipt %s of %s by agent %q was not saved: %v\n", receipt.ID, receipt.Tool, receipt.Actor, err)
}

// settle reports a failed write from its receipt. It returns false when the
// receipt adds nothing to the error: no write was started.
func (w *write) settle(ctx context.Context, call mcp.NativeCall) (mcp.NativeResult, bool) {
	id := w.receipt.ID
	if w.failure != nil && !errors.Is(w.failure, errRepeated) {
		if stored, found, _ := w.journal.Query(context.WithoutCancel(ctx), w.receipt.Actor, id); found && !w.same(stored) {
			return refused(id, "This operation_id was already used for a different call. Use a new one."), true
		}
		switch {
		case errors.Is(w.failure, audit.ErrBusy):
			return busy(id), true
		case errors.Is(w.failure, audit.ErrFull):
			return refused(id, "The receipt store is full. Set audit_dir to a new folder, or move the old receipts away while no server runs."), true
		}
		w.app.unsaved(w.receipt, w.failure)
		return refused(id, "No receipt could be saved, so nothing was started. The receipt store needs attention."), true
	}
	stored, found, err := w.journal.Query(context.WithoutCancel(ctx), w.receipt.Actor, id)
	if !w.started && w.failure == nil {
		return mcp.NativeResult{}, false
	}
	if err != nil || !found || stored.State == audit.Unknown {
		return unknown(id), true
	}
	if w.started && stored.State == audit.Observed {
		return mcp.NativeResult{Value: map[string]any{"action_id": id, "result": nil,
			"notice": "The write completed. Its reply was withheld because it could not be read safely or the grant changed."}}, true
	}
	if w.started {
		return mcp.NativeResult{}, false
	}
	if stored.State == audit.Refused {
		return refused(id, "This operation_id was used for a call that was refused. Nothing changed. Use a new one."), true
	}
	if _, err := call.Reauthenticate(); err != nil {
		return refused(call.ActionID, "The grant changed during the call."), true
	}
	return mcp.NativeResult{Value: stored}, true
}

func (w *write) same(stored audit.Receipt) bool {
	return stored.Tool == w.receipt.Tool && stored.Digest == w.receipt.Digest
}

func (a *application) registerReceipts(context.Context) error {
	return a.server.Register(mcp.NativeTool{
		Name: "connector_action_receipts", Family: mcp.Connector,
		Description: "Read the receipt of one of your writes or refused writes by its action_id.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"action_id":{"type":"string"}},"required":["action_id"],"additionalProperties":false}`),
		Allow:       func(authority.Principal) bool { return true },
		Annotations: map[string]bool{"readOnlyHint": true, "openWorldHint": false}, BatchSafe: true,
		Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
			var args struct {
				ActionID string `json:"action_id"`
			}
			if err := decodeArguments(call.Arguments, &args); err != nil {
				return invalid(call.ActionID, err)
			}
			p, err := call.Reauthenticate()
			if err != nil {
				return refused(call.ActionID, "The grant changed during the call.")
			}
			receipts := []audit.Receipt{}
			for _, journal := range a.journals {
				receipt, found, err := journal.Query(ctx, p.Identity, args.ActionID)
				if err != nil {
					return problem(call.ActionID, "CALL_FAILED", envelope.NotDispatched, true, "The receipt store cannot be read.")
				}
				if found {
					receipts = append(receipts, receipt)
				}
			}
			return mcp.NativeResult{Value: map[string]any{"receipts": receipts}}
		},
	})
}
