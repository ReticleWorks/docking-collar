package collar

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/mcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/tracks"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

type callKey struct{}

type invocation struct {
	call     mcp.NativeCall
	journal  *audit.Local
	receipt  audit.Receipt
	prepared atomic.Bool
}

var errRepeated = errors.New("receipt already reserved")

type fileLedger struct{}

func (fileLedger) Prepare(ctx context.Context, _ tracks.Caller, _ []tracks.Change) error {
	call, ok := ctx.Value(callKey{}).(*invocation)
	if !ok || call.journal == nil {
		return audit.ErrUnavailable
	}
	call.prepared.Store(true)
	start, err := call.journal.Reserve(ctx, call.receipt)
	if err != nil {
		return err
	}
	if !start {
		return errRepeated
	}
	return nil
}

func (l fileLedger) Finish(ctx context.Context, _ tracks.Caller, success bool) error {
	state := audit.Unknown
	if success {
		state = audit.Observed
	}
	return l.finish(ctx, state)
}

func (l fileLedger) Abandon(ctx context.Context, _ tracks.Caller) error {
	return l.finish(ctx, audit.Refused)
}

func (fileLedger) finish(ctx context.Context, state audit.Outcome) error {
	call, ok := ctx.Value(callKey{}).(*invocation)
	if !ok || call.journal == nil {
		return audit.ErrUnavailable
	}
	return call.journal.Finish(context.WithoutCancel(ctx), call.receipt, state)
}

func within(target, base string) bool { return target == base || strings.HasPrefix(target, base+"/") }

func fileGrant(p authority.Principal, route tracks.Route) bool {
	if route.Mode == tracks.Read || route.Mode == tracks.TransferRead {
		return p.CanRead(route.Track)
	}
	return slices.ContainsFunc(p.LiveWrites(), func(prefix string) bool { return within(prefix, route.Track) })
}

func authorizeFile(ctx context.Context, _ tracks.Caller, target tracks.Target) error {
	call, ok := ctx.Value(callKey{}).(*invocation)
	if !ok {
		return authority.ErrRefused
	}
	p, err := call.call.Reauthenticate()
	if err != nil || p.Identity != call.call.Principal.Identity || !fileGrant(p, target.Route) {
		return authority.ErrRefused
	}
	if target.Path == "" {
		return nil
	}
	read := target.Mode == tracks.Read || target.Mode == tracks.TransferRead
	if !p.PathAllowed(target.Track, target.Path, !read) {
		return authority.ErrRefused
	}
	if read {
		return nil
	}
	full := path.Join(target.Track, target.Path)
	if !slices.ContainsFunc(p.LiveWrites(), func(prefix string) bool { return within(full, prefix) }) {
		return authority.ErrRefused
	}
	return nil
}

func (a *application) registerFilesystem() error {
	engine, err := tracks.NewConfiguredEngine(tracks.EngineConfig{
		Authorize: authorizeFile, Ledger: fileLedger{}, ViewerURL: a.config.ViewerURL,
	}, a.config.trackDefinitions())
	if err != nil {
		return err
	}
	journals := make(map[string]*audit.Local)
	for _, track := range a.config.Tracks {
		if !track.ReadOnly {
			journals[track.Name], err = a.auditFor(track.AuditDir)
			if err != nil {
				return err
			}
		}
	}
	routes := engine.Routes()
	for name, route := range routes {
		read := route.Mode == tracks.Read
		allow := func(p authority.Principal, _ string) bool {
			if route.Track != "" {
				return fileGrant(p, route)
			}
			for _, track := range a.config.Tracks {
				if effective, ok := routes[track.Name+"_"+route.Verb]; ok && fileGrant(p, effective) {
					return true
				}
			}
			return false
		}
		description := "Filesystem " + strings.ReplaceAll(route.Verb, "_", " ") + "."
		if route.Verb == "search" {
			description = "Find files by name or path using a glob pattern. File contents are not searched."
		}
		if err := a.server.RegisterNativeTool(mcp.NativeTool{
			Name: name, Description: description,
			InputSchema: fileSchema(route), Allow: allow, Unlisted: route.Track != "" && name != route.Track+"_"+route.Verb,
			AuthorizeAs: func(args json.RawMessage) string { return engine.CanonicalName(name, args) },
			Annotations: map[string]bool{"readOnlyHint": read}, BatchSafe: read,
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
				return runFile(ctx, engine, journals, name, route, call)
			},
		}); err != nil {
			return err
		}
	}
	return a.server.RegisterNativeTool(mcp.NativeTool{
		Name: "connector_action_receipts", Description: "Read a local action receipt by its ID.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"action_id":{"type":"string"}},"required":["action_id"],"additionalProperties":false}`),
		Allow:       func(authority.Principal, string) bool { return true },
		Annotations: map[string]bool{"readOnlyHint": true}, BatchSafe: true,
		Handle: a.readReceipt,
	})
}

func runFile(ctx context.Context, engine *tracks.Engine, journals map[string]*audit.Local, name string,
	route tracks.Route, call mcp.NativeCall) mcp.NativeResult {
	var args map[string]json.RawMessage
	if !specengine.UniqueJSON(call.Arguments) || json.Unmarshal(call.Arguments, &args) != nil || args == nil {
		return invalidArguments(call.ActionID)
	}
	track := route.Track
	if track == "" && json.Unmarshal(args["track"], &track) != nil {
		return invalidArguments(call.ActionID)
	}
	actor := call.Principal.Identity
	id, operation := call.ActionID, ""
	write := route.Mode != tracks.Read
	if raw, present := args["operation_id"]; write && present {
		if json.Unmarshal(raw, &operation) != nil || !specengine.SafeSegment(operation) || len(operation) > 160 {
			return invalidArguments(call.ActionID)
		}
		id, _ = specengine.IntentDigest(actor, operation)
		delete(args, "operation_id")
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return invalidArguments(call.ActionID)
	}
	if route.Track == "" {
		delete(args, "track")
	}
	digest, err := specengine.IntentDigest(track, route.Verb, args)
	if err != nil {
		return invalidArguments(call.ActionID)
	}
	in := &invocation{call: call, journal: journals[track],
		receipt: audit.Receipt{ID: id, Actor: actor, Tool: track + "_" + route.Verb, Digest: digest}}
	ctx = context.WithValue(ctx, callKey{}, in)
	value, err := engine.Call(ctx, tracks.Caller{Actor: actor, ActionID: id, Principal: call.Principal}, name, raw)
	if err != nil {
		if errors.Is(err, tracks.ErrArguments) && !in.prepared.Load() {
			return invalidArguments(id)
		}
		if !write && errors.Is(err, tracks.ErrMissing) {
			result := denied(id)
			result.Message = "File not found."
			return result
		}
		if in.prepared.Load() {
			if receipt, ok, lookupErr := in.journal.Query(context.WithoutCancel(ctx), actor, id); ok || lookupErr != nil {
				if ok && (receipt.Digest != digest || receipt.Tool != in.receipt.Tool || receipt.State == audit.Refused) {
					return denied(id)
				}
				if errors.Is(err, errRepeated) {
					current, authErr := call.Reauthenticate()
					if authErr != nil || !reflect.DeepEqual(current, call.Principal) {
						return denied(id)
					}
					if lookupErr == nil && ok && receipt.State == audit.Observed {
						return mcp.NativeResult{Value: receipt}
					}
				}
				return unknown(id)
			}
		}
		return denied(id)
	}
	current, err := call.Reauthenticate()
	if err != nil || !reflect.DeepEqual(current, call.Principal) {
		if write {
			return unknown(id)
		}
		return denied(id)
	}
	if write {
		return mcp.NativeResult{Value: map[string]any{"action_id": id, "result": value}}
	}
	if text, ok := value.(tracks.Text); ok {
		return mcp.NativeResult{Text: &text.Value, StructuredText: text.Structured, ResultTool: engine.CanonicalName(name, raw)}
	}
	return mcp.NativeResult{Value: value, External: true, ResultTool: engine.CanonicalName(name, raw)}
}

func (a *application) readReceipt(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
	var args struct {
		ActionID string `json:"action_id"`
	}
	if tracks.Decode(call.Arguments, &args, []string{"action_id"}) != nil || args.ActionID == "" {
		return denied(call.ActionID)
	}
	p, err := call.Reauthenticate()
	if err != nil || p.Identity != call.Principal.Identity {
		return denied(call.ActionID)
	}
	receipts := []audit.Receipt{}
	for _, store := range a.audits {
		r, ok, err := store.Query(ctx, p.Identity, args.ActionID)
		if err != nil {
			return denied(call.ActionID)
		}
		if ok {
			if len(receipts) != 0 {
				return denied(call.ActionID)
			}
			receipts = append(receipts, r)
		}
	}
	return mcp.NativeResult{Value: map[string]any{"receipts": receipts}}
}

func invalidArguments(id string) mcp.NativeResult {
	result := denied(id)
	result.Message = "Invalid arguments. Check the tool input schema."
	return result
}

func denied(id string) mcp.NativeResult {
	problem := envelope.New("CALL_REFUSED", envelope.NotDispatched, false, id)
	return mcp.NativeResult{Problem: &problem, Message: "Operation refused."}
}

func unknown(id string) mcp.NativeResult {
	problem := envelope.New("OUTCOME_UNKNOWN", envelope.Unknown, false, id)
	return mcp.NativeResult{Problem: &problem, Message: "Check the original action receipt before retrying."}
}

func fileSchema(route tracks.Route) json.RawMessage {
	properties := map[string]any{}
	required := []string{}
	add := func(name, kind string, must bool) {
		properties[name] = map[string]string{"type": kind}
		if must {
			required = append(required, name)
		}
	}
	if route.Track == "" {
		add("track", "string", true)
	}
	objects := func(name, first, second string, hash bool) {
		fields := map[string]any{first: map[string]string{"type": "string"}, second: map[string]string{"type": "string"}}
		if hash {
			fields["expected_sha256"] = map[string]string{"type": "string"}
		}
		properties[name] = map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": fields, "required": []string{first, second}, "additionalProperties": false}}
		required = append(required, name)
	}
	switch route.Verb {
	case "read_files":
		properties["paths"] = map[string]any{"type": "array", "items": map[string]string{"type": "string"}}
		required = append(required, "paths")
		add("length", "integer", false)
	case "list":
		add("path", "string", false)
		add("offset", "integer", false)
		add("limit", "integer", false)
	case "search":
		add("pattern", "string", true)
		add("continuation", "string", false)
		add("limit", "integer", false)
	case "move_file", "move_dir", "copy_file":
		add("source", "string", true)
		add("destination", "string", true)
	case "write_files":
		objects("files", "path", "content", true)
	default:
		add("path", "string", true)
		switch route.Verb {
		case "read", "read_binary":
			add("offset", "integer", false)
			add("length", "integer", false)
		case "write_file", "append_file":
			add("content", "string", true)
		case "upload_file":
			add("content_base64", "string", true)
		case "edit_file":
			objects("edits", "oldText", "newText", false)
			add("dryRun", "boolean", false)
		}
	}
	if route.Mode != tracks.Read {
		add("operation_id", "string", false)
		add("expected_sha256", "string", false)
	}
	raw, _ := json.Marshal(map[string]any{"type": "object", "properties": properties, "required": required})
	return raw
}
