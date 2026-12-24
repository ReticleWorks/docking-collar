package collar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
	"github.com/ReticleWorks/docking-collar/internal/tracks"
)

const (
	transferPath = "/transfers/"
	// transferTime bounds one transfer after its link was opened.
	transferTime = 10 * time.Minute
	// An upload is held in memory until it is complete, so only a few run at once.
	uploadSlots = 4

	defaultTransferSeconds = 300
	defaultTransferBytes   = 50 << 20
	maxTransferBytes       = 64 << 20 // the limit of every file write
)

// transferTool is one direction. operation is the folder tool that needs the
// same grant.
type transferTool struct {
	name, method, operation, description string
	write                                bool
}

var transferTools = []transferTool{
	{"file_transfer_download", http.MethodGet, "read_binary", "Get a link that downloads one file with an HTTP GET. The link works once. " +
		"Use it for a file that is too large to read through a tool.", false},
	{"file_transfer_upload", http.MethodPut, "upload_file", "Get a link that creates or replaces one file with the body of an HTTP PUT, for example curl -T FILE URL. " +
		"The link works once. Missing parent folders are created.", true},
}

// ticket is the right to move one file once. Its call authenticates the agent
// again when the link is used, so a revoked grant ends the link.
type ticket struct {
	transferTool
	call        *fileCall
	track, path string
	expected    *string
}

type transfers struct {
	app     *application
	engine  *tracks.Engine
	tickets vault[ticket]
	uploads chan struct{}
}

// registerTransfers adds the two tools and the address of their links. Only a
// server over HTTP can offer them.
func (a *application) registerTransfers() error {
	t := &transfers{app: a, engine: a.files, uploads: make(chan struct{}, uploadSlots)}
	journals := map[string]*audit.Local{}
	for _, track := range a.config.Tracks {
		journal, err := a.journal(track.AuditDir)
		if err != nil {
			return err
		}
		journals[track.Name] = journal
	}
	life := number("Seconds until the link expires.", 1)
	life["maximum"] = a.config.Transfers.MaxSeconds
	for _, tool := range transferTools {
		fields := map[string]property{"track": text("Folder name."), "path": text("Path inside the folder."), "expires_seconds": life}
		if tool.write {
			fields["expected_sha256"] = text("Refuse the upload unless the file has this SHA-256 when it arrives.")
		}
		schema, err := json.Marshal(objectSchema(fields, "expires_seconds", "expected_sha256"))
		if err != nil {
			return err
		}
		if err := a.server.Register(mcp.NativeTool{
			Name: tool.name, Family: mcp.Files, Description: tool.description, InputSchema: schema,
			Annotations: map[string]bool{"readOnlyHint": !tool.write, "openWorldHint": false, "destructiveHint": tool.write},
			Allow: func(p authority.Principal) bool {
				return slices.ContainsFunc(a.config.Tracks, func(track Track) bool {
					return !(tool.write && track.ReadOnly) && fileGrant(p, track.Name, tool.write) == nil
				})
			},
			Denied: func(_ context.Context, call mcp.NativeCall) string {
				var args struct{ Track string }
				_ = json.Unmarshal(call.Arguments, &args)
				if journal := journals[args.Track]; journal != nil {
					a.denied(call, journal, tool.name)
				}
				return errorText(fileGrant(call.Principal, args.Track, tool.write))
			},
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
				return t.mint(ctx, tool, journals, call)
			},
		}); err != nil {
			return err
		}
	}
	a.server.Routes.Handle(transferPath+"{ticket}", t)
	return nil
}

// mint checks the grant and the path now, and returns a link.
func (t *transfers) mint(ctx context.Context, tool transferTool, journals map[string]*audit.Local, call mcp.NativeCall) mcp.NativeResult {
	limits := t.app.config.Transfers
	args := struct {
		Track    string  `json:"track"`
		Path     string  `json:"path"`
		Seconds  int     `json:"expires_seconds"`
		Expected *string `json:"expected_sha256"`
	}{Seconds: min(defaultTransferSeconds, limits.MaxSeconds)}
	if err := decodeArguments(call.Arguments, &args); err != nil {
		return invalid(call.ActionID, err)
	}
	if args.Seconds < 1 || args.Seconds > limits.MaxSeconds {
		return invalid(call.ActionID, fmt.Errorf("expires_seconds must be 1 to %d", limits.MaxSeconds))
	}
	if args.Expected != nil && !tool.write {
		return invalid(call.ActionID, errors.New("expected_sha256 is for uploads"))
	}
	journal := journals[args.Track]
	if journal == nil {
		return refused(call.ActionID, "track must name a configured folder.")
	}
	// A policy that takes the folder tool away takes the link away as well.
	operation := args.Track + "_" + tool.operation
	admit := call.Reauthenticate
	call.Reauthenticate = func() (authority.Principal, error) {
		p, err := admit()
		if err != nil {
			return p, err
		}
		policy, err := t.app.policy.Current()
		if err == nil && !policy.AllowsOperation(p, operation) {
			err = authority.ErrRefused
		}
		return p, err
	}
	w, _, err := t.app.newWrite(call, journal, tool.name)
	if err != nil {
		return invalid(call.ActionID, err)
	}
	current := &fileCall{NativeCall: call, write: w}
	ctx = context.WithValue(ctx, fileCallKey{}, current)
	if _, err := call.Reauthenticate(); err != nil {
		t.app.denied(call, journal, tool.name)
		return refused(call.ActionID, "The policy's deny list or tools allowlist excludes "+operation+".")
	}
	reply := map[string]any{"action_id": call.ActionID, "method": tool.method}
	if tool.write {
		err = t.engine.CanPut(ctx, args.Track, args.Path)
		reply["max_bytes"] = limits.MaxBytes
	} else {
		reply["size"], err = t.size(ctx, args.Track, args.Path)
	}
	if err != nil {
		return t.app.fileFailure(ctx, current, call.ActionID, err)
	}
	token, expires, err := t.tickets.issue(call.Principal.Identity,
		ticket{tool, current, args.Track, args.Path, args.Expected}, time.Duration(args.Seconds)*time.Second)
	if err != nil {
		return problem(call.ActionID, "CALL_RETRY", envelope.NotDispatched, true, "This agent has too many unused links. Use one, or wait until they expire.")
	}
	base := limits.BaseURL
	if base == "" {
		base = mcp.BaseURL(ctx)
	}
	reply["url"], reply["expires_at"] = base+transferPath+token, expires.UTC().Format(time.RFC3339)
	return mcp.NativeResult{Value: reply}
}

func (t *transfers) size(ctx context.Context, track, input string) (int64, error) {
	file, err := t.engine.Open(ctx, track, input)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// ServeHTTP uses up a link. The link is gone before any byte moves.
func (t *transfers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		select {
		case t.uploads <- struct{}{}:
			defer func() { <-t.uploads }()
		default:
			w.Header().Set("Retry-After", "5")
			answer(w, http.StatusServiceUnavailable, problem(envelope.NewActionID(), "CALL_RETRY", envelope.NotDispatched, true, "Too many uploads are running. The link still works."))
			return
		}
	}
	link, ok := t.tickets.take(r.PathValue("ticket"), func(link ticket) bool { return link.method == r.Method })
	if !ok {
		answer(w, http.StatusNotFound, refused(envelope.NewActionID(), "This link is unknown, used or expired, or it needs another HTTP method."))
		return
	}
	deadline := time.Now().Add(transferTime)
	control := http.NewResponseController(w)
	if err := errors.Join(control.SetReadDeadline(deadline), control.SetWriteDeadline(deadline)); err != nil {
		t.fail(r.Context(), w, link, err)
		return
	}
	ctx := context.WithValue(r.Context(), fileCallKey{}, link.call)
	if link.write {
		t.upload(ctx, w, r, link)
	} else {
		t.download(ctx, w, link)
	}
}

func (t *transfers) upload(ctx context.Context, w http.ResponseWriter, r *http.Request, link ticket) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, t.app.config.Transfers.MaxBytes))
	if err != nil {
		t.fail(ctx, w, link, err)
		return
	}
	value, err := t.engine.Put(ctx, link.track, link.path, data, link.expected)
	if err != nil {
		t.fail(ctx, w, link, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"action_id": link.call.ActionID, "result": value})
}

func (t *transfers) download(ctx context.Context, w http.ResponseWriter, link ticket) {
	file, err := t.engine.Open(ctx, link.track, link.path)
	if err != nil {
		t.fail(ctx, w, link, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.fail(ctx, w, link, err)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	header.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(link.path)}))
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "no-store")
	state := audit.Observed
	if _, err := io.CopyN(w, file, info.Size()); err != nil {
		state = audit.Unknown // the client has a part of the file
	}
	receipt := link.call.write.receipt
	if err := link.call.write.journal.Record(receipt, state); err != nil {
		t.app.unsaved(receipt, err)
	}
}

// fail answers for a link that moved nothing, and leaves its receipt.
func (t *transfers) fail(ctx context.Context, w http.ResponseWriter, link ticket, err error) {
	id := link.call.ActionID
	var missing denial
	var tooLarge *http.MaxBytesError
	var reason tracks.Problem
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, tracks.ErrUnknown):
		answer(w, status, unknown(id))
		return
	case errors.As(err, &missing):
		status = http.StatusForbidden
	case errors.Is(err, tracks.ErrCAS):
		status = http.StatusConflict
	case errors.Is(err, tracks.ErrMissing):
		status = http.StatusNotFound
	case errors.Is(err, audit.ErrBusy):
		status = http.StatusServiceUnavailable
	case errors.As(err, &tooLarge):
		status = http.StatusRequestEntityTooLarge
		err = tracks.Problem(fmt.Sprintf("The upload is larger than %d bytes.", tooLarge.Limit))
	case errors.As(err, &reason):
		status = http.StatusBadRequest
	}
	result := t.app.fileFailure(ctx, link.call, id, err)
	if missing == "" && !link.call.write.started { // fileFailure saves a denial itself
		t.app.denied(link.call.NativeCall, link.call.write.journal, link.name)
	}
	answer(w, status, result)
}

func answer(w http.ResponseWriter, status int, result mcp.NativeResult) {
	mcp.Refuse(w, status, *result.Problem, result.Message)
}
