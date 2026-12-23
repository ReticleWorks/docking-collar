// Reader dispatches the native filesystem track read verbs.
package tracks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
)

type ReadConfig struct {
	Roots     map[string]string
	ViewerURL string
	Timeout   time.Duration
	Strict    bool
}

type Reader struct {
	config     ReadConfig
	trackNames []string
	slots      chan struct{}
}

func newReader(config ReadConfig, names []string) *Reader {
	config.Roots = maps.Clone(config.Roots)
	config.ViewerURL = strings.TrimRight(config.ViewerURL, "/")
	if config.Timeout <= 0 {
		config.Timeout = 10 * time.Second
	}
	config.Timeout = min(config.Timeout, 60*time.Second)
	return &Reader{config: config, trackNames: names, slots: make(chan struct{}, 16)}
}

type operation struct {
	verb   string
	action string
}

var operations = []operation{
	{"fs_read", "read"}, {"fs_list", "list"}, {"fs_info", "info"},
	{"fs_search", "search"}, {"fs_read_batch", "read_files"},
}

func (s *Reader) Register(add func(name string, fn HandlerFunc)) {
	for _, op := range operations {
		add(op.verb, func(ctx context.Context, principal authority.Principal, raw json.RawMessage) (any, error) {
			return s.alias(ctx, principal, op, raw)
		})
		for _, track := range s.trackNames {
			add(track+"_"+op.action, func(ctx context.Context, principal authority.Principal, raw json.RawMessage) (any, error) {
				return s.call(ctx, principal, track, op.action, raw)
			})
		}
	}
}

func (s *Reader) alias(ctx context.Context, principal authority.Principal, op operation, raw json.RawMessage) (any, error) {
	var args map[string]json.RawMessage
	var track string
	if json.Unmarshal(raw, &args) != nil || json.Unmarshal(args["track"], &track) != nil || !slices.Contains(s.trackNames, track) {
		return nil, fmt.Errorf("%s needs track, one of: %s", op.verb, strings.Join(s.trackNames, ", "))
	}
	delete(args, "track")
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	return s.call(ctx, principal, track, op.action, raw)
}

func (s *Reader) call(ctx context.Context, principal authority.Principal, track, action string, raw json.RawMessage) (any, error) {
	root := s.config.Roots[track]
	if root == "" {
		return nil, ErrFallback
	}
	if action == "search" {
		return s.runSearch(ctx, principal, track, root, raw)
	}
	timeout, message := s.config.Timeout, fmt.Sprintf("mount stalled: file-track I/O exceeded its %g s deadline", s.config.Timeout.Seconds())
	return RunIO(ctx, timeout, message, s.slots, func(ctx context.Context) (any, error) {
		if action == "read_files" {
			return s.batch(ctx, principal, track, root, raw)
		}
		args, err := readArguments(action, raw)
		if err != nil {
			return nil, err
		}
		rel, err := s.relative(track, root, args.Path, true)
		if err != nil {
			return nil, err
		}
		if err := s.readPath(ctx, principal, track, action, path.Clean(rel)); err != nil {
			return nil, err
		}
		jail, err := OpenJail(root)
		if err != nil {
			return nil, err
		}
		defer jail.Close()
		return s.do(ctx, principal, jail, track, action, rel, args)
	})
}

type readArgs struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	Length *int64 `json:"length"`
}

func readArguments(action string, raw json.RawMessage) (readArgs, error) {
	var args readArgs
	var err error
	switch action {
	case "read":
		err = Decode(raw, &args, []string{"path"}, "offset", "length")
	case "info":
		err = Decode(raw, &args, []string{"path"})
	case "list":
		limit := int64(500)
		list := struct {
			Path   string `json:"path"`
			Offset int64  `json:"offset"`
			Limit  *int64 `json:"limit"`
		}{Limit: &limit}
		err = Decode(raw, &list, nil, "path", "offset", "limit")
		args = readArgs{Path: list.Path, Offset: list.Offset, Length: list.Limit}
	}
	if err != nil {
		return args, err
	}
	// The schema says minimum 0: a negative offset is refused, never clamped.
	if args.Offset < 0 {
		return args, errors.New("offset must be a non-negative integer")
	}
	return args, validLength(args.Length)
}

func validLength(length *int64) error {
	if length != nil && *length <= 0 {
		return errors.New("length must be a positive integer or null")
	}
	return nil
}

func (s *Reader) relative(track, root, input string, viewer bool) (string, error) {
	if viewer {
		for _, prefix := range []string{"ms-word:ofe|u|", "ms-excel:ofe|u|", "ms-powerpoint:ofe|u|"} {
			input = strings.TrimPrefix(input, prefix)
		}
		if rest, ok := strings.CutPrefix(input, s.config.ViewerURL+"/"); s.config.ViewerURL != "" && ok {
			link, err := url.Parse("/" + rest)
			if err != nil || !utf8.ValidString(link.Path) {
				return "", errors.New("viewer link path is not valid UTF-8")
			}
			rawPath := strings.TrimLeft(link.EscapedPath(), "/")
			share, relative, _ := strings.Cut(rawPath, "/")
			owner := share
			if !slices.Contains(s.trackNames, owner) {
				return "", errors.New("viewer link names an unavailable track")
			}
			if owner != track {
				return "", fmt.Errorf("this viewer link is in %s; use the %s_* tools", owner, owner)
			}
			input, _ = url.PathUnescape(relative)
		}
	}
	base := strings.TrimRight(root, "/")
	if input == base {
		input = ""
	} else if trimmed, ok := strings.CutPrefix(input, base+"/"); ok {
		input = trimmed
	} else {
		input = strings.TrimLeft(input, "/")
	}
	if strings.ContainsRune(input, 0) || slices.Contains(strings.Split(input, "/"), "..") {
		return "", errors.New("path may not contain '..' or NUL")
	}
	return input, nil
}

// PrivateEntry identifies staging and quarantine names across all share tracks.
func PrivateEntry(name string) bool {
	return strings.HasPrefix(name, ".connector-trash") || strings.HasPrefix(name, ".connector-stage-") ||
		strings.HasPrefix(name, ".connector-upload-")
}

type readAuthorizationKey struct{}

func (s *Reader) readPath(ctx context.Context, principal authority.Principal, track, verb, relative string) error {
	return readPath(ctx, principal, track, verb, relative, !s.config.Strict)
}

func readPath(ctx context.Context, principal authority.Principal, track, verb, relative string, allowPython bool) error {
	if authorize, ok := ctx.Value(readAuthorizationKey{}).(func(context.Context, string) error); ok {
		if slices.ContainsFunc(strings.Split(strings.ToLower(relative), "/"), PrivateEntry) {
			return errors.New("private connector storage")
		}
		return authorize(ctx, relative)
	}
	return checkScope(principal, track, verb, relative, allowPython)
}
