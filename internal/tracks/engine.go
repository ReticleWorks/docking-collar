package tracks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/nfc"
)

// Problem is a refusal whose text is safe to show the caller. It never holds a
// path outside the folder.
type Problem string

func (p Problem) Error() string { return string(p) }

const (
	ErrMissing       = Problem("File not found.")
	ErrParentMissing = Problem("The parent folder does not exist.")
	ErrExists        = Problem("The destination already exists.")
	ErrCAS           = Problem("The file changed: its sha256 does not match.")
	errEscape        = Problem("The path leaves the folder.")
	errSymlink       = Problem("The path may not pass through a symbolic link.")
	errNotFile       = Problem("The path is not a regular file.")
	errNotDirectory  = Problem("The path is not a directory.")
	errPrivate       = Problem("The path names temporary storage used by Docking Collar.")
	errProtected     = Problem("The path is protected from writes by the folder configuration.")
	errRaced         = Problem("The file changed while it was opened. Try again.")
	errTooLarge      = Problem("The file exceeds the 64 MiB limit for writes.")
)

// ErrArguments marks a call whose arguments do not fit the tool.
var ErrArguments = errors.New("invalid arguments")

// ErrUnknown marks a write that may have taken effect in part.
var ErrUnknown = errors.New("the outcome of the write is unknown")

// errAbandoned means the operation still runs although its request has ended.
var errAbandoned = errors.New("the file operation has not returned")

const (
	ioTimeout = 10 * time.Second
	// lockWait is shorter, so a busy folder is reported before the call times out.
	lockWait = 5 * time.Second
	ioSlots  = 16
)

// verb describes one file operation and its fs_ alias, which takes the folder
// as an argument.
type verb struct {
	write bool
	alias string
}

var verbs = map[string]verb{
	"list": {false, "list"}, "info": {false, "info"}, "read": {false, "read"}, "search": {false, "search"},
	"read_binary": {false, "read_binary"}, "read_files": {false, "read_batch"},
	"write_file": {true, "write"}, "append_file": {true, "append"}, "edit_file": {true, "edit"},
	"upload_file": {true, "upload"}, "write_files": {true, "write_batch"}, "make_dir": {true, "make_dir"},
	"move_file": {true, "move"}, "move_dir": {true, "move_dir"}, "copy_file": {true, "copy"},
}

// Route is one operation on one folder. An fs_ route has no folder until a call
// names it.
type Route struct {
	Track, Verb string
	Write       bool
}

// Target is a route and the clean relative path it touches. An empty path asks
// only about the route.
type Target struct {
	Route
	Path string
}

// Ledger keeps the receipt of the write in ctx. Lock waits until ctx ends to
// become the only writer below root, in this process and all others. Prepare
// runs before any effect and Finish after it. Abandon records that nothing
// changed.
type Ledger interface {
	Lock(ctx context.Context, root string) (io.Closer, error)
	Prepare(ctx context.Context) error
	Finish(ctx context.Context, done bool) error
	Abandon(ctx context.Context) error
}

type EngineConfig struct {
	// Authorize checks the caller's current grant for one target.
	Authorize func(context.Context, Target) error
	Ledger    Ledger
	// ViewerURL lets a caller paste a link such as VIEWER_URL/notes/a.md as a path.
	ViewerURL string
}

type Engine struct {
	cfg    EngineConfig
	tracks map[string]TrackConfig
	routes map[string]Route
	slots  chan struct{}
}

func NewEngine(cfg EngineConfig, configs []TrackConfig) (*Engine, error) {
	selected, err := validateTracks(configs)
	if err != nil {
		return nil, err
	}
	cfg.ViewerURL = strings.TrimRight(cfg.ViewerURL, "/")
	e := &Engine{cfg: cfg, tracks: selected, routes: map[string]Route{},
		slots: make(chan struct{}, ioSlots)}
	for name, track := range selected {
		for action, v := range verbs {
			if !track.ReadOnly || !v.write {
				e.routes[name+"_"+action] = Route{name, action, v.write}
				e.routes["fs_"+v.alias] = Route{"", action, v.write}
			}
		}
	}
	return e, nil
}

// Routes lists every tool name the configuration offers.
func (e *Engine) Routes() map[string]Route { return maps.Clone(e.routes) }

// Resolve names the folder route behind an fs_ call. It reports false when no
// configured folder offers the operation.
func (e *Engine) Resolve(name string, raw json.RawMessage) (string, Route, bool) {
	route, ok := e.routes[name]
	if ok && route.Track == "" {
		var args struct {
			Track string `json:"track"`
		}
		_ = json.Unmarshal(raw, &args)
		name = args.Track + "_" + route.Verb
		route, ok = e.routes[name]
	}
	return name, route, ok
}

// Call runs one operation. The caller has already authenticated.
func (e *Engine) Call(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	alias := e.routes[name].Track == ""
	_, route, ok := e.Resolve(name, raw)
	if !ok {
		return nil, e.unknownTrack()
	}
	if alias {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, ErrArguments
		}
		delete(fields, "track")
		raw, _ = json.Marshal(fields)
	}
	return e.run(ctx, ioTimeout, route, func(ctx context.Context, op *operation) (any, error) {
		if route.Write {
			return op.write(ctx, raw)
		}
		return op.read(ctx, raw)
	})
}

func (e *Engine) unknownTrack() error {
	return Problem("track must be one of: " + strings.Join(slices.Sorted(maps.Keys(e.tracks)), ", ") + ", and allow this operation.")
}

// run opens the folder of an admitted route for work. Writes to one folder run
// one at a time, across all processes. Before a write holds the lock it has
// changed nothing, and once ctx has ended it starts no effect.
func (e *Engine) run(ctx context.Context, timeout time.Duration, route Route, work func(context.Context, *operation) (any, error)) (any, error) {
	if err := e.cfg.Authorize(ctx, Target{Route: route}); err != nil {
		return nil, err
	}
	var locked atomic.Bool
	value, err := runIO(ctx, timeout, e.slots, func(ctx context.Context) (any, error) {
		jail, err := openJail(e.tracks[route.Track].Root)
		if err != nil {
			return nil, err
		}
		defer jail.Close()
		op := &operation{engine: e, route: route, track: e.tracks[route.Track], jail: jail}
		if !route.Write {
			return work(ctx, op)
		}
		wait, cancel := context.WithTimeout(ctx, lockWait)
		defer cancel()
		lock, err := e.cfg.Ledger.Lock(wait, filepath.Clean(op.track.Root))
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		locked.Store(true)
		return work(ctx, op)
	})
	if locked.Load() && errors.Is(err, errAbandoned) {
		return nil, errors.Join(ErrUnknown, err)
	}
	return value, explain(err)
}

// operation is one admitted call on one folder.
type operation struct {
	engine *Engine
	route  Route
	track  TrackConfig
	jail   *jail
}

// explain replaces an operating system error, which can hold a host path, with
// text for the caller. It keeps the markers the receipt depends on.
func explain(err error) error {
	var problem Problem
	if err == nil || errors.As(err, &problem) || errors.Is(err, ErrArguments) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		problem = ErrMissing
	} else if errors.Is(err, os.ErrExist) {
		problem = ErrExists
	} else if errors.Is(err, os.ErrPermission) {
		problem = "The operating system denied access to this path."
	} else if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		problem = "The file system does not support this operation."
	} else if errors.Is(err, context.DeadlineExceeded) {
		problem = "The file system did not answer in time."
	} else {
		return err
	}
	return fmt.Errorf("%w: %w", problem, err)
}

// allowed checks a clean relative path against private names and the grant.
func (op *operation) allowed(ctx context.Context, relative string) error {
	if slices.ContainsFunc(strings.Split(relative, "/"), privateEntry) {
		return errPrivate
	}
	return op.engine.cfg.Authorize(ctx, Target{op.route, relative})
}

const stagePrefix = ".collar-stage-"

// privateEntry hides a staged write that has not been swapped into place.
func privateEntry(name string) bool { return strings.HasPrefix(strings.ToLower(name), stagePrefix) }

// target cleans the path of a write and checks it.
func (op *operation) target(ctx context.Context, input string) (string, error) {
	rel, err := op.relative(input)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", Problem("path must name something inside the folder.")
	}
	folded := nfc.Key(rel)
	for _, prefix := range op.track.ProtectedPrefixes {
		if within(folded, prefix) || within(prefix, folded) {
			return "", errProtected
		}
	}
	return rel, op.allowed(ctx, rel)
}

func within(target, base string) bool { return target == base || strings.HasPrefix(target, base+"/") }

// relative accepts a path inside the folder, its absolute form, or a viewer link.
func (op *operation) relative(input string) (string, error) {
	if viewer := op.engine.cfg.ViewerURL; viewer != "" {
		if link, ok := strings.CutPrefix(input, viewer+"/"); ok {
			var err error
			if input, err = op.viewerPath(link); err != nil {
				return "", err
			}
		}
	}
	base := strings.TrimRight(op.track.Root, "/")
	if input == base {
		input = ""
	} else if trimmed, ok := strings.CutPrefix(input, base+"/"); ok {
		input = trimmed
	}
	if strings.ContainsAny(input, "\\\x00") || strings.HasPrefix(input, "/") || slices.Contains(strings.Split(input, "/"), "..") {
		return "", errEscape
	}
	return path.Clean(input), nil
}

// decode reads tool arguments strictly. A required name must be present and not
// null.
func decode(raw json.RawMessage, dst any, required ...string) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return fmt.Errorf("%w: expected an object", ErrArguments)
	}
	for _, name := range required {
		if value, ok := fields[name]; !ok || string(value) == "null" {
			return fmt.Errorf("%w: %s is required", ErrArguments, name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return fmt.Errorf("%w: %s", ErrArguments, strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}

// runIO bounds the wait and the number of file operations in flight. A call on
// a stalled network mount can outlive its request; it keeps its slot until the
// operating system returns.
func runIO(ctx context.Context, timeout time.Duration, slots chan struct{}, work func(context.Context) (any, error)) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	type result struct {
		value any
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-slots }()
		value, err := work(ctx)
		done <- result{value, err}
	}()
	select {
	case <-ctx.Done():
		return nil, errors.Join(errAbandoned, ctx.Err())
	case out := <-done:
		return out.value, out.err
	}
}

func readAll(ctx context.Context, reader io.Reader) ([]byte, error) {
	return io.ReadAll(contextReader{ctx, reader})
}

// contextReader stops a long read once its request has ended.
type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(b)
}
