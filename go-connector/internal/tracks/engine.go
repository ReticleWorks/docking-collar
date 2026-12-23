// Engine resolves filesystem names onto one verb and track.
package tracks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/nameindex"
)

type Mode uint8

const (
	Read Mode = iota
	Write
	Remove
	TransferRead
	TransferWrite
)

type verb struct {
	mode  Mode
	alias string
}

var verbs = map[string]verb{
	"list": {Read, "list"}, "info": {Read, "info"}, "read": {Read, "read"},
	"read_binary": {Read, "read_binary"}, "read_files": {Read, "read_batch"},
	"search": {Read, "search"}, "index": {Read, ""},
	"write_file": {Write, "write"}, "edit_file": {Write, "edit"},
	"append_file": {Write, "append"}, "upload_file": {Write, "upload"},
	"write_files": {Write, "write_batch"}, "make_dir": {Write, "make_dir"},
	"move_file": {Write, "move"}, "move_dir": {Write, "move_dir"}, "copy_file": {Write, "copy"},
	"delete_file": {Remove, "delete"}, "delete_files": {Remove, "delete_batch"},
	"delete_dir": {Remove, "delete_dir"}, "download_session": {TransferRead, "download_session"},
	"upload_session":        {TransferWrite, "upload_session"},
	"upload_session_status": {TransferWrite, "upload_session_status"},
	"upload_session_close":  {TransferWrite, "upload_session_close"},
	"add":                   {Write, ""}, "publish": {Write, ""},
}

func share(name string, _ verb) bool { return name != "index" && name != "add" && name != "publish" }

type Route struct {
	Track, Verb string
	Mode        Mode
}

type Caller struct {
	Actor     string
	ActionID  string
	Principal authority.Principal
}

type Target struct {
	Route
	Path string
}

// Authorize checks live grants and the normalized resource. An empty path
// denotes route-level admission. Delete authorizations include any required
// operator approval. Ledger records are committed before effect.
type Authorize func(context.Context, Caller, Target) error

type Change struct {
	Target
	Before, After string
	Trash         string
	Preimage      []byte
}

type Ledger interface {
	Prepare(context.Context, Caller, []Change) error
	Finish(context.Context, Caller, bool) error
}

// NoteResolver selects the assigned project/session target and supplies the
// redacted/formatted content. Target names from the caller carry no authority.
// WriteSetResolver verifies the live w<digest> namespace and resolves the
// child worker's track-rooted paths to a single configured track.
type WriteSetResolver func(context.Context, Caller, string, string, json.RawMessage) (string, json.RawMessage, error)

// LiveWritePaths returns this caller's current canonical track-relative write
// grants, after applying each grant's expiry and the caller's authority ceiling.
type LiveWritePaths func(context.Context, Caller) ([]string, error)

type ConsoleRead func(context.Context, Caller) bool

type NoteResolver func(context.Context, Caller, string, json.RawMessage) ([]Note, error)

type Note struct {
	Path    string
	Content []byte
	Append  bool
}

type EngineConfig struct {
	Roots        map[string]string
	ViewerURL    string
	Timeout      time.Duration
	Authorize    Authorize
	Ledger       Ledger
	Notes        NoteResolver
	WriteSet     WriteSetResolver
	LiveWrites   LiveWritePaths
	ConsoleRead  ConsoleRead
	DeleteBudget *DeleteBudget
	DeleteReview func(context.Context, Caller, []Change) error
	Transfers    *Transfers
	Now          func() time.Time
}

type Engine struct {
	cfg     EngineConfig
	routes  map[string]Route
	tracks  map[string]TrackConfig
	reads   map[string]HandlerFunc
	slots   chan struct{}
	writers map[string]chan struct{}
}

// NewConfiguredEngine serves only the tracks selected by the deployment.
// The caller still supplies current authority and a durable write ledger.
func NewConfiguredEngine(cfg EngineConfig, configs []TrackConfig) (*Engine, error) {
	selected, err := trackConfigurations(configs)
	if err != nil {
		return nil, err
	}
	cfg.Roots = make(map[string]string, len(selected))
	for name, track := range selected {
		cfg.Roots[name] = track.Root
	}
	return newEngine(cfg, selected), nil
}

func newEngine(cfg EngineConfig, configured map[string]TrackConfig) *Engine {
	if cfg.WriteSet == nil && cfg.LiveWrites != nil {
		cfg.WriteSet = resolveLiveWriteSet(cfg.Roots, cfg.LiveWrites)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	cfg.Timeout = min(cfg.Timeout, 60*time.Second)
	e := &Engine{cfg: cfg, tracks: configured, reads: map[string]HandlerFunc{},
		slots: make(chan struct{}, 16), writers: map[string]chan struct{}{}}
	for _, root := range cfg.Roots {
		root = filepath.Clean(root)
		e.writers[root] = make(chan struct{}, 1)
	}
	readConfig := ReadConfig{Roots: cfg.Roots, ViewerURL: cfg.ViewerURL, Timeout: cfg.Timeout, Strict: true}
	e.routes = configuredRoutes(configured, cfg)
	reader := newReader(readConfig, configuredTrackNames(configured))
	reader.Register(func(name string, handler HandlerFunc) {
		e.reads[name] = handler
	})
	return e
}

func configuredRoutes(configured map[string]TrackConfig, cfg EngineConfig) map[string]Route {
	routes := make(map[string]Route)
	for track, def := range configured {
		for name, v := range verbs {
			if !share(name, v) || def.ReadOnly && v.mode != Read && v.mode != TransferRead ||
				v.mode == Remove && cfg.DeleteBudget == nil ||
				(v.mode == TransferRead || v.mode == TransferWrite) && cfg.Transfers == nil {
				continue
			}
			routes[track+"_"+name] = Route{track, name, v.mode}
			if v.alias != "" {
				routes["fs_"+v.alias] = Route{"", name, v.mode}
			}
		}
		if !def.ReadOnly {
			routes[track+"_create_directory"] = Route{track, "make_dir", Write}
		}
	}
	return routes
}

func (e *Engine) Routes() map[string]Route { return maps.Clone(e.routes) }

// CanonicalName resolves the configured route used for authorization and
// result provenance. Invalid aliases remain unexpanded.
func (e *Engine) CanonicalName(name string, raw json.RawMessage) string {
	route, exists := e.routes[name]
	if !exists {
		return name
	}
	if route.Track == "" {
		var args struct {
			Track string `json:"track"`
		}
		if json.Unmarshal(raw, &args) != nil {
			return name
		}
		route.Track = args.Track
	}
	candidate := route.Track + "_" + route.Verb
	if _, exists := e.routes[candidate]; exists {
		return candidate
	}
	return name
}

var writeSetRoute = regexp.MustCompile(`^(w[0-9a-f]{10})_(write_file|edit_file|move_file|create_directory)$`)

func (e *Engine) Call(ctx context.Context, caller Caller, name string, raw json.RawMessage) (any, error) {
	route, exists := e.routes[name]
	if !exists {
		matched := writeSetRoute.FindStringSubmatch(name)
		if matched == nil || e.cfg.WriteSet == nil {
			return nil, errors.New("unknown filesystem route")
		}
		track, args, err := e.cfg.WriteSet(ctx, caller, matched[1], matched[2], raw)
		if err != nil {
			return nil, err
		}
		action := matched[2]
		if action == "create_directory" {
			action = "make_dir"
		}
		route, exists = e.routes[track+"_"+action]
		if !exists || route.Mode != Write {
			return nil, errors.New("invalid live write set")
		}
		raw = args
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, errors.New("arguments must be an object")
	}
	if route.Track == "" {
		if json.Unmarshal(fields["track"], &route.Track) != nil {
			return nil, errors.New("track is required")
		}
		if _, available := e.routes[route.Track+"_"+route.Verb]; !available {
			return nil, errors.New("verb unavailable on track")
		}
		delete(fields, "track")
		raw, _ = json.Marshal(fields)
	}
	if e.cfg.Authorize == nil || caller.Actor == "" {
		return nil, errors.New("filesystem authority unavailable")
	}
	if err := e.cfg.Authorize(ctx, caller, Target{Route: route}); err != nil {
		return nil, err
	}
	root := e.cfg.Roots[route.Track]
	if !filepath.IsAbs(root) {
		return nil, errors.New("track unavailable")
	}
	if e.tracks == nil && route.Track == "workspace" && route.Mode == Read && e.cfg.ConsoleRead != nil && e.cfg.ConsoleRead(ctx, caller) {
		caller.Principal.Row.Type = "console"
	}
	if fn := e.reads[route.Track+"_"+route.Verb]; route.Mode == Read && fn != nil {
		if e.tracks != nil {
			ctx = context.WithValue(ctx, readAuthorizationKey{}, func(ctx context.Context, relative string) error {
				return e.cfg.Authorize(ctx, caller, Target{Route: route, Path: relative})
			})
		}
		out, err := fn(ctx, caller.Principal, raw)
		if errors.Is(err, ErrFallback) {
			return nil, errors.New("native filesystem read unavailable for this input")
		}
		return out, e.explainMissing(ctx, route, root, raw, err)
	}
	out, err := e.dispatch(ctx, caller, route, root, raw)
	return out, e.explainMissing(ctx, route, root, raw, err)
}

func (e *Engine) dispatch(ctx context.Context, caller Caller, route Route, root string, raw json.RawMessage) (any, error) {
	return RunIO(ctx, e.cfg.Timeout, "filesystem deadline exceeded; inspect the action receipt before retrying",
		e.slots, func(ctx context.Context) (any, error) {
			jail, err := OpenJail(root)
			if err != nil {
				return nil, err
			}
			defer jail.Close()
			switch route.Mode {
			case Read:
				return e.read(ctx, caller, route, jail, raw)
			case TransferRead, TransferWrite:
				return e.transfer(ctx, caller, route, jail, raw)
			default:
				writer := e.writers[filepath.Clean(root)]
				select {
				case writer <- struct{}{}:
					defer func() { <-writer }()
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					return e.mutate(ctx, caller, route, jail, raw)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		})
}

func (e *Engine) relative(route Route, raw string) (string, error) {
	root := e.cfg.Roots[route.Track]
	if strings.HasPrefix(raw, "/") {
		if raw == root {
			raw = "."
		} else {
			var ok bool
			raw, ok = strings.CutPrefix(raw, strings.TrimRight(root, "/")+"/")
			if !ok {
				return "", ErrEscape
			}
		}
	}
	if strings.ContainsAny(raw, "\\\x00") || slices.Contains(strings.Split(raw, "/"), "..") {
		return "", ErrEscape
	}
	rel := path.Clean(raw)
	if !filepath.IsLocal(rel) || (rel == "." && route.Mode != Read && route.Mode != TransferWrite) {
		return "", ErrEscape
	}
	for part := range strings.SplitSeq(strings.ToLower(rel), "/") {
		if PrivateEntry(part) {
			return "", errors.New("private connector storage")
		}
	}
	if route.Mode == Write || route.Mode == Remove || route.Mode == TransferWrite {
		cfg := e.tracks[route.Track]
		if cfg.ReadOnly {
			return "", errors.New("track is read-only")
		}
		lower := nameindex.FoldPolicyPath(rel)
		for _, prefix := range cfg.ProtectedPrefixes {
			if within(lower, prefix) || within(prefix, lower) {
				return "", errors.New("protected write target")
			}
		}
	}
	return rel, nil
}

func (e *Engine) target(ctx context.Context, caller Caller, route Route, raw string) (string, error) {
	rel, err := e.relative(route, raw)
	if err != nil {
		return "", err
	}
	if e.tracks == nil && route.Mode == Read && nameindex.Protected(route.Track, rel, caller.Principal.Row.Type != "console") {
		return "", errors.New("protected path")
	}
	if err := e.cfg.Authorize(ctx, caller, Target{route, rel}); err != nil {
		return "", err
	}
	if route.Mode == Write || route.Mode == Remove {
		full := route.Track + "/" + rel
		for _, denied := range caller.Principal.Protection.Paths {
			denied = strings.ToLower(path.Clean(denied))
			if within(strings.ToLower(full), denied) || within(denied, strings.ToLower(full)) {
				return "", fmt.Errorf("protected write target")
			}
		}
		for _, pattern := range caller.Principal.Protection.RootPatterns {
			match, err := path.Match(strings.ToLower(pattern), strings.Split(strings.ToLower(rel), "/")[0])
			if err != nil || match {
				return "", errors.New("protected write root")
			}
		}
	}
	return rel, nil
}

func within(target, base string) bool { return target == base || strings.HasPrefix(target, base+"/") }
