package collar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
	"github.com/ReticleWorks/docking-collar/internal/tracks"
)

// fileCall carries one tool call through the file engine.
type fileCall struct {
	mcp.NativeCall
	write *write
}

type fileCallKey struct{}

func fileCallOf(ctx context.Context) *fileCall { return ctx.Value(fileCallKey{}).(*fileCall) }

// fileLedger keeps the receipt of the write in the context.
type fileLedger struct{}

func (fileLedger) Lock(ctx context.Context, root string) (io.Closer, error) {
	return fileCallOf(ctx).write.journal.Lock(ctx, "folder-"+digest(root)[:16])
}

func (fileLedger) Prepare(ctx context.Context) error { return fileCallOf(ctx).write.reserve(ctx) }

func (fileLedger) Finish(ctx context.Context, done bool) error {
	state := audit.Unknown
	if done {
		state = audit.Observed
	}
	return fileCallOf(ctx).write.finish(ctx, state)
}

func (fileLedger) Abandon(ctx context.Context) error {
	return fileCallOf(ctx).write.finish(ctx, audit.Refused)
}

func within(target, base string) bool { return target == base || strings.HasPrefix(target, base+"/") }

// fileGrant checks a folder without a path.
func fileGrant(p authority.Principal, folder string, write bool) error {
	if !write {
		if p.CanRead(folder) {
			return nil
		}
		return deny("Agent %q may not read the folder %q. The policy would need %q in its tracks.", p.Identity, folder, folder)
	}
	if slices.ContainsFunc(p.LiveWrites(), func(grant string) bool { return within(grant, folder) }) {
		return nil
	}
	return deny("Agent %q may not write to the folder %q. The policy would need %q in its writes.", p.Identity, folder, folder)
}

func authorizeFile(ctx context.Context, target tracks.Target) error {
	p, err := fileCallOf(ctx).Reauthenticate()
	if err != nil {
		return deny("The grant changed during the call.")
	}
	if err := fileGrant(p, target.Track, target.Write); err != nil || target.Path == "" {
		return err
	}
	if !p.PathAllowed(target.Track, target.Path, target.Write) {
		return deny("The policy excludes this path for agent %q.", p.Identity)
	}
	full := path.Join(target.Track, target.Path)
	if target.Write && !slices.ContainsFunc(p.LiveWrites(), func(grant string) bool { return within(full, grant) }) {
		return deny("Agent %q may not write to this path. Its writes in the policy cover only: %s.", p.Identity, strings.Join(p.LiveWrites(), ", "))
	}
	return nil
}

func (a *application) registerFiles(context.Context) error {
	engine, err := tracks.NewEngine(tracks.EngineConfig{Authorize: authorizeFile, Ledger: fileLedger{}, ViewerURL: a.config.ViewerURL}, a.config.folders())
	if err != nil {
		return err
	}
	a.files = engine
	journals := map[string]*audit.Local{}
	for _, track := range a.config.Tracks {
		if track.ReadOnly {
			continue
		}
		if journals[track.Name], err = a.journal(track.AuditDir); err != nil {
			return err
		}
	}
	routes := engine.Routes()
	for name, route := range routes {
		allow := func(p authority.Principal) bool {
			if route.Track != "" {
				return fileGrant(p, route.Track, route.Write) == nil
			}
			return slices.ContainsFunc(a.config.Tracks, func(track Track) bool {
				_, offered := routes[track.Name+"_"+route.Verb]
				return offered && fileGrant(p, track.Name, route.Write) == nil
			})
		}
		if err := a.server.Register(mcp.NativeTool{
			Name: name, Family: mcp.Files, Description: fileDescription(route), InputSchema: fileSchema(route), Allow: allow,
			AuthorizeAs: func(args json.RawMessage) string { canonical, _, _ := engine.Resolve(name, args); return canonical },
			Annotations: mcp.Annotations{ReadOnly: !route.Write, Idempotent: !route.Write || route.Verb == "make_dir" || route.Verb == "copy_file",
				Destructive: route.Write && !slices.Contains([]string{"append_file", "make_dir", "copy_file"}, route.Verb)},
			BatchSafe: !route.Write,
			Denied: func(ctx context.Context, call mcp.NativeCall) string {
				canonical, target, ok := engine.Resolve(name, call.Arguments)
				if !ok {
					return "Tool unavailable to this agent. Use describe_tool to list the tools it can call."
				}
				if target.Write {
					a.denied(call, journals[target.Track], canonical)
				}
				return errorText(fileGrant(call.Principal, target.Track, target.Write))
			},
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
				return a.runFile(ctx, engine, journals, name, call)
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *application) runFile(ctx context.Context, engine *tracks.Engine, journals map[string]*audit.Local, name string, call mcp.NativeCall) mcp.NativeResult {
	canonical, target, known := engine.Resolve(name, call.Arguments)
	current := &fileCall{NativeCall: call}
	id, args := call.ActionID, call.Arguments
	if known && target.Write {
		w, rest, err := a.newWrite(call, journals[target.Track], canonical)
		if err != nil {
			return invalid(id, err)
		}
		current.write, id, args = w, w.receipt.ID, rest
	}
	value, err := engine.Call(context.WithValue(ctx, fileCallKey{}, current), name, args)
	if errors.Is(err, tracks.ErrUnknown) {
		return unknown(id)
	}
	if err != nil {
		return a.fileFailure(ctx, current, id, err)
	}
	if current.write != nil {
		return mcp.NativeResult{Value: map[string]any{"action_id": id, "result": value}}
	}
	if _, err := call.Reauthenticate(); err != nil {
		return refused(id, "The grant changed during the call.")
	}
	if text, ok := value.(tracks.Text); ok {
		return mcp.NativeResult{Text: (*string)(&text), ResultTool: canonical}
	}
	return mcp.NativeResult{Value: value, External: true, ResultTool: canonical}
}

func (a *application) fileFailure(ctx context.Context, call *fileCall, id string, err error) mcp.NativeResult {
	if call.write != nil {
		if result, settled := call.write.settle(ctx, call.NativeCall); settled {
			return result
		}
	}
	if errors.Is(err, audit.ErrBusy) {
		return busy(id)
	}
	var missing denial
	if errors.As(err, &missing) {
		if call.write != nil && !call.write.started {
			a.denied(call.NativeCall, call.write.journal, call.write.receipt.Tool)
			id = call.ActionID
		}
		return refused(id, string(missing))
	}
	if errors.Is(err, tracks.ErrArguments) {
		return refused(id, "Invalid arguments: "+strings.TrimPrefix(err.Error(), "invalid arguments: ")+". Check the tool input schema.")
	}
	var reason tracks.Problem
	if errors.As(err, &reason) {
		return refused(id, string(reason))
	}
	return problem(id, "CALL_FAILED", envelope.NotDispatched, true, "The file operation failed before it changed anything.")
}

var fileDescriptions = map[string]string{
	"list":        "List a folder in name order.",
	"info":        "Show whether a path exists, with its type, size and modification time.",
	"read":        "Read a text file. A long file is returned in pages; read on with offset.",
	"search":      "Find files and folders by name or path with a glob pattern. File contents are not searched.",
	"read_binary": "Read a file as base64, in pages of up to 3 MiB.",
	"read_files":  "Read the start of up to 50 text files.",
	"write_file":  "Create or replace a text file. Missing parent folders are created.",
	"append_file": "Add text to the end of a file, or create it.",
	"edit_file":   "Replace exact text in a UTF-8 file. Each oldText must match once.",
	"upload_file": "Create or replace a file from base64.",
	"write_files": "Create or replace up to 100 text files in one call.",
	"make_dir":    "Create a folder and its missing parents.",
	"move_file":   "Move or rename a file. It never replaces an existing path.",
	"move_dir":    "Move or rename a folder. It never replaces an existing path.",
	"copy_file":   "Copy a file. It never replaces an existing path.",
}

func fileDescription(route tracks.Route) string {
	if route.Track == "" {
		return fileDescriptions[route.Verb] + " The track argument names the folder."
	}
	return fileDescriptions[route.Verb] + " Folder: " + route.Track + "."
}

type property map[string]any

func text(description string) property { return property{"type": "string", "description": description} }

func number(description string, minimum int) property {
	return property{"type": "integer", "minimum": minimum, "description": description}
}

// objectSchema marks every property that is not in optional as required.
func objectSchema(properties map[string]property, optional ...string) property {
	required := []string{}
	for name := range properties {
		if !slices.Contains(optional, name) {
			required = append(required, name)
		}
	}
	slices.Sort(required)
	return property{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

var operationID = text("Your own identifier for this write. Repeating the same call with it returns the first receipt and changes nothing.")

func fileSchema(route tracks.Route) json.RawMessage {
	const relative = "Path inside the folder."
	expected := text("Refuse the write unless the file has this SHA-256 now.")
	var fields map[string]property
	var optional []string
	switch route.Verb {
	case "list":
		fields = map[string]property{"path": text(relative + " Omit it for the top."), "offset": number("next_offset of the previous page.", 0),
			"limit": number("Entries for each page. The default is 500.", 1)}
		optional = []string{"path", "offset", "limit"}
	case "info", "make_dir":
		fields = map[string]property{"path": text(relative)}
	case "read", "read_binary":
		fields = map[string]property{"path": text(relative), "offset": number("Byte to start at.", 0), "length": number("Bytes to read, at most 3 MiB.", 1)}
		optional = []string{"offset", "length"}
	case "read_files":
		fields = map[string]property{"paths": {"type": "array", "items": text(relative), "minItems": 1, "maxItems": 50},
			"length": number("Bytes to read from each file.", 1)}
		optional = []string{"length"}
	case "search":
		fields = map[string]property{
			"pattern":      text("A name or a glob. *.md matches at any depth; reports/2026-*.md starts in reports; ** stands for any folders."),
			"depth":        number("Folder levels to search below the start.", 1),
			"limit":        number("Matches for each page, at most 1000.", 1),
			"continuation": text("continuation of the previous page."),
		}
		optional = []string{"depth", "limit", "continuation"}
	case "write_file", "append_file":
		fields = map[string]property{"path": text(relative), "content": text("Text to write."), "expected_sha256": expected}
	case "upload_file":
		fields = map[string]property{"path": text(relative), "content_base64": text("File content as base64."), "expected_sha256": expected}
	case "edit_file":
		edit := objectSchema(map[string]property{"oldText": text("Text to replace. It must occur once."), "newText": text("Replacement text.")})
		fields = map[string]property{"path": text(relative), "edits": {"type": "array", "items": edit, "minItems": 1},
			"dryRun": {"type": "boolean", "description": "Check the edits without writing."}, "expected_sha256": expected}
		optional = []string{"dryRun"}
	case "write_files":
		file := objectSchema(map[string]property{"path": text(relative), "content": text("Text to write."), "expected_sha256": expected}, "expected_sha256")
		fields = map[string]property{"files": {"type": "array", "items": file, "minItems": 1, "maxItems": 100}}
	case "move_file", "move_dir", "copy_file":
		fields = map[string]property{"source": text(relative), "destination": text("New path inside the same folder.")}
	}
	if route.Track == "" {
		fields["track"] = text("Folder name.")
	}
	if route.Write {
		fields["operation_id"] = operationID
	}
	raw, _ := json.Marshal(objectSchema(fields, append(optional, "expected_sha256", "operation_id")...))
	return raw
}
