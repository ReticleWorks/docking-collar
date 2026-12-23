package tracks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
)

var trashName = regexp.MustCompile(`^\.connector-trash(-[0-9a-f]{32})?$`)

type searchArgs struct {
	Pattern      string  `json:"pattern"`
	Offset       int64   `json:"offset"`
	Depth        *int    `json:"depth"`
	Continuation string  `json:"continuation"`
	Limit        *int    `json:"limit"`
	EntryBudget  int     `json:"entry_budget"`
	PageSeconds  float64 `json:"page_seconds"`
}

type searchFrame struct {
	Path     string `json:"path"`
	Phase    int    `json:"phase"`
	Group    *int   `json:"group"`
	After    string `json:"after"`
	AfterDir string `json:"after_dir"`
}

type searchCursor struct {
	Version      int           `json:"v"`
	Root         string        `json:"root"`
	Start        string        `json:"start"`
	Pattern      string        `json:"pattern"`
	Depth        *int          `json:"depth"`
	Scope        bool          `json:"scope"`
	Remaining    int64         `json:"remaining"`
	Position     int64         `json:"position"`
	DepthLimited bool          `json:"depth_limited"`
	Stack        []searchFrame `json:"stack"`
	Pending      *string       `json:"pending"`
}

type searchResult struct {
	Paths        []string `json:"paths"`
	More         bool     `json:"more"`
	NextOffset   *int64   `json:"next_offset"`
	Continuation *string  `json:"continuation"`
	DepthLimited bool     `json:"depth_limited"`
	Stalled      bool     `json:"stalled,omitempty"`
}

func firstFrame(relative string) searchFrame {
	group := 0
	return searchFrame{Path: relative, Group: &group}
}

func splitGlob(pattern string) (string, []string, error) {
	pattern = path.Clean(pattern)
	if pattern == "." {
		return "", nil, errors.New("pattern is empty")
	}
	parts := strings.Split(pattern, "/")
	cut := len(parts) - 1
	for i, part := range parts {
		if strings.ContainsAny(part, "*?[") {
			cut = i
			break
		}
	}
	glob := parts[cut:]
	for len(glob) > 1 && glob[0] == "**" {
		glob = glob[1:]
	}
	return strings.Join(parts[:cut], "/"), glob, nil
}

func globPatterns(glob []string, strict bool) ([]*regexp.Regexp, error) {
	patterns := make([]*regexp.Regexp, 0, len(glob))
	for _, part := range glob {
		var expression strings.Builder
		expression.WriteString("(?s)^")
		for i := 0; i < len(part); i++ {
			switch part[i] {
			case '*':
				expression.WriteString(".*")
			case '?':
				expression.WriteByte('.')
			case '[':
				start := i + 1
				if start < len(part) && part[start] == '!' {
					start++
				}
				if start < len(part) && part[start] == ']' {
					start++
				}
				j := strings.IndexByte(part[start:], ']')
				if j < 0 {
					expression.WriteString(`\[`)
					continue
				}
				body := part[i+1 : start+j]
				if strict {
					expression.WriteString(nativeGlobClass(body))
					i = start + j
					continue
				}
				expression.WriteByte('[')
				if strings.HasPrefix(body, "!") {
					expression.WriteByte('^')
					body = body[1:]
				}
				for _, char := range body {
					if strings.ContainsRune(`\[]^`, char) {
						expression.WriteByte('\\')
					}
					expression.WriteRune(char)
				}
				expression.WriteByte(']')
				i = start + j
			default:
				if strings.ContainsRune(`\.+()|^$`, rune(part[i])) {
					expression.WriteByte('\\')
				}
				expression.WriteByte(part[i])
			}
		}
		expression.WriteByte('$')
		re, err := regexp.Compile(expression.String())
		if err != nil {
			if strict {
				return nil, errors.New("invalid file-name glob")
			}
			// Python accepts some character-class ranges that RE2 refuses.
			return nil, ErrFallback
		}
		patterns = append(patterns, re)
	}
	return patterns, nil
}

func nativeGlobClass(body string) string {
	body, negated := strings.CutPrefix(body, "!")
	chars := []rune(body)
	var class strings.Builder
	literal := func(char rune) {
		if strings.ContainsRune(`\[]^-`, char) {
			class.WriteByte('\\')
		}
		class.WriteRune(char)
	}
	for i := 0; i < len(chars); {
		if i+2 < len(chars) && chars[i+1] == '-' {
			// fnmatch drops backwards ranges instead of treating them as invalid globs.
			if chars[i] <= chars[i+2] {
				literal(chars[i])
				class.WriteByte('-')
				literal(chars[i+2])
			}
			i += 3
			continue
		}
		literal(chars[i])
		i++
	}
	if class.Len() == 0 {
		if negated {
			return "."
		}
		return `[^\x00-\x{10ffff}]`
	}
	if negated {
		return "[^" + class.String() + "]"
	}
	return "[" + class.String() + "]"
}

func matchGlob(folder, relative string, patterns []*regexp.Regexp) bool {
	if folder != "" {
		relative = strings.TrimPrefix(relative, folder+"/")
	}
	parts := strings.Split(relative, "/")
	if len(parts) < len(patterns) {
		return false
	}
	parts = parts[len(parts)-len(patterns):]
	for i, re := range patterns {
		if !re.MatchString(parts[i]) {
			return false
		}
	}
	return true
}

func pathDepth(relative string) int {
	if relative == "" {
		return 0
	}
	return 1 + strings.Count(relative, "/")
}

func beneath(folder, relative string) bool {
	return (folder == "" || relative == folder || strings.HasPrefix(relative, folder+"/")) &&
		(relative == "" || (path.Clean(relative) == relative && relative != "." && relative != ".." &&
			!strings.HasPrefix(relative, "../") && !strings.HasPrefix(relative, "/") && !strings.ContainsRune(relative, 0)))
}

func readCursor(ctx context.Context, token string, start searchCursor, principal authority.Principal, track string) (searchCursor, error) {
	if token == "" {
		return start, nil
	}
	var cursor searchCursor
	invalid := errors.New("search continuation is invalid")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(token, "="))
	if err != nil {
		return cursor, invalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(raw, &cursor) != nil {
		return cursor, invalid
	}
	if _, ok := fields["scope"]; !ok && cursor.Version == 1 && track != "workspace" {
		cursor.Scope, cursor.Version = start.Scope, 2
	} else if !ok || (string(fields["scope"]) != "true" && string(fields["scope"]) != "false") {
		return cursor, errors.New("search continuation read scope is unknown; restart the search")
	}
	if cursor.Scope != start.Scope {
		return cursor, errors.New("search continuation read scope changed; restart the search")
	}
	if cursor.Version != 2 || cursor.Root != start.Root || cursor.Start != start.Start || cursor.Pattern != start.Pattern ||
		start.Depth != nil && (cursor.Depth == nil || *cursor.Depth != *start.Depth) ||
		cursor.Depth != nil && *cursor.Depth < 1 || cursor.Remaining < 0 || cursor.Position < cursor.Remaining ||
		len(cursor.Stack) == 0 || cursor.Depth != nil && len(cursor.Stack)-1 > *cursor.Depth {
		return cursor, errors.New("search continuation does not match this root, folder, pattern and depth")
	}
	for i, frame := range cursor.Stack {
		if !beneath(cursor.Start, frame.Path) || searchPath(ctx, principal, track, frame.Path) != nil {
			return cursor, invalid
		}
		switch frame.Phase {
		case 0:
			if frame.Group == nil || (*frame.Group != 0 && *frame.Group != 1) || frame.AfterDir != "" {
				return cursor, invalid
			}
		case 1:
			if frame.Group != nil || frame.After != "" {
				return cursor, invalid
			}
		default:
			return cursor, invalid
		}
		for _, name := range []string{frame.After, frame.AfterDir} {
			if name != "" && (name == "." || name == ".." || strings.ContainsAny(name, "/\x00") ||
				searchPath(ctx, principal, track, path.Join(frame.Path, name)) != nil) {
				return cursor, invalid
			}
		}
		if i == 0 && frame.Path != cursor.Start {
			return cursor, invalid
		}
		if i > 0 {
			parent := cursor.Stack[i-1]
			if parent.Phase != 1 || parent.AfterDir == "" || path.Join(parent.Path, parent.AfterDir) != frame.Path {
				return cursor, invalid
			}
		}
	}
	// Older Python cursors may still point into a quarantine.
	for i, frame := range cursor.Stack[1:] {
		if trashName.MatchString(path.Base(frame.Path)) {
			cursor.Stack = cursor.Stack[:i+1]
			break
		}
	}
	if cursor.Pending != nil {
		for _, part := range strings.Split(strings.TrimPrefix(*cursor.Pending, cursor.Start+"/"), "/") {
			if trashName.MatchString(part) {
				cursor.Pending = nil
				break
			}
		}
	}
	return cursor, nil
}

type searchNames struct {
	dirs  []string
	files []string
}

func scanFrame(ctx context.Context, jail *Jail, frame searchFrame, principal authority.Principal, track, start, resolvedStart string) (searchNames, error) {
	var names searchNames
	relative := path.Clean(frame.Path)
	suffix := relative
	if relative == start {
		suffix = ""
	} else if start != "." {
		suffix = strings.TrimPrefix(relative, start+"/")
	}
	real, err := jail.Resolve(relative)
	if err != nil || searchPath(ctx, principal, track, real) != nil ||
		real != path.Join(resolvedStart, suffix) {
		return names, errors.New("search continuation path is no longer a directory under the track root")
	}
	dir, err := jail.OpenDirect(real, true)
	if err != nil {
		return names, fileError(err)
	}
	defer dir.Close()
	for {
		if err := ctx.Err(); err != nil {
			return names, err
		}
		entries, err := dir.ReadDir(256)
		for _, entry := range entries {
			name := entry.Name()
			full := path.Join(frame.Path, name)
			if PrivateEntry(strings.ToLower(name)) || searchPath(ctx, principal, track, full) != nil {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 && (ctx.Value(readAuthorizationKey{}) != nil || len(principal.Row.ExcludePaths) > 0 || principal.Row.WorkspacePrefix != "") {
				if target, err := jail.Resolve(full); err != nil || searchPath(ctx, principal, track, target) != nil {
					continue
				}
			}
			if entry.IsDir() {
				names.dirs = append(names.dirs, name)
			} else {
				names.files = append(names.files, name)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return names, fileError(err)
		}
	}
	slices.Sort(names.dirs)
	slices.Sort(names.files)
	return names, nil
}

func (s *Reader) runSearch(ctx context.Context, principal authority.Principal, track, root string, raw json.RawMessage) (any, error) {
	var latest atomic.Pointer[searchResult]
	publish := func(page searchResult) { latest.Store(&page) }
	out, err := RunIO(ctx, min(s.config.Timeout, 5*time.Second),
		"mount stalled: file-name search exceeded its deadline; use a narrower pattern", s.slots,
		func(ctx context.Context) (any, error) { return s.search(ctx, principal, track, root, raw, publish) })
	var deadline deadlineError
	if errors.As(err, &deadline) {
		if saved := latest.Load(); saved != nil {
			page := *saved
			page.Stalled = true
			return page, nil
		}
	}
	return out, err
}

func (s *Reader) search(ctx context.Context, principal authority.Principal, track, root string, raw json.RawMessage, publish func(searchResult)) (any, error) {
	limit := 200
	args := searchArgs{Limit: &limit, EntryBudget: 1000, PageSeconds: 3}
	if err := Decode(raw, &args, []string{"pattern"}, "offset", "depth", "continuation", "limit", "entry_budget", "page_seconds"); err != nil {
		return nil, err
	}
	if args.Limit == nil || *args.Limit < 1 || args.EntryBudget < 1 || args.PageSeconds <= 0 {
		return nil, errors.New("limit, entry_budget and page_seconds must be positive")
	}
	if args.Offset < 0 || args.Depth != nil && *args.Depth < 1 {
		return nil, errors.New("offset must be non-negative and depth must be positive or null")
	}
	if args.Continuation != "" && args.Offset != 0 {
		return nil, errors.New("continue with either offset or continuation, not both")
	}
	pattern, err := s.relative(track, root, args.Pattern, false)
	if err != nil {
		return nil, err
	}
	folder, glob, err := splitGlob(pattern)
	if err != nil {
		return nil, err
	}
	if err := s.readPath(ctx, principal, track, "search", folder); err != nil {
		return nil, err
	}
	patterns, err := globPatterns(glob, s.config.Strict)
	if err != nil {
		return nil, err
	}
	cursor, err := readCursor(ctx, args.Continuation, searchCursor{
		Version: 2, Root: root, Start: folder, Pattern: pattern, Depth: args.Depth,
		Scope: false, Remaining: args.Offset, Position: args.Offset,
		Stack: []searchFrame{firstFrame(folder)},
	}, principal, track)
	if err != nil {
		return nil, err
	}
	jail, err := OpenJail(root)
	if err != nil {
		return nil, err
	}
	defer jail.Close()
	startPath := path.Clean(folder)
	first, err := jail.Resolve(startPath)
	if err != nil {
		return nil, fmt.Errorf("file-name search failed: folder not found: %s", folder)
	}
	if err := s.readPath(ctx, principal, track, "search", first); err != nil {
		return nil, err
	}
	if !s.config.Strict && first != startPath {
		return nil, ErrFallback
	}
	start := time.Now()
	hits := []string{}
	var lastCheckpoint time.Time
	checkpoint := func() error {
		if time.Since(lastCheckpoint) < 25*time.Millisecond {
			return nil
		}
		page, err := searchPage(cursor, slices.Clone(hits))
		if err != nil {
			return err
		}
		publish(page)
		lastCheckpoint = time.Now()
		return nil
	}
	if cursor.Pending != nil {
		pending := *cursor.Pending
		real, err := jail.Resolve(pending)
		distance := pathDepth(pending) - pathDepth(folder)
		if !beneath(folder, pending) || distance < 1 ||
			cursor.Depth != nil && distance-1 > *cursor.Depth || err != nil ||
			searchPath(ctx, principal, track, pending) != nil || searchPath(ctx, principal, track, real) != nil ||
			!matchGlob(folder, pending, patterns) {
			return nil, errors.New("search continuation contains an invalid pending path")
		}
		hits = append(hits, pending)
		cursor.Position++
		cursor.Pending = nil
		if err := checkpoint(); err != nil {
			return nil, err
		}
	}
	frames := make([]searchNames, 0, len(cursor.Stack))
	for _, frame := range cursor.Stack {
		names, err := scanFrame(ctx, jail, frame, principal, track, startPath, first)
		if err != nil {
			return nil, err
		}
		frames = append(frames, names)
	}
	for visited := 0; len(cursor.Stack) > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		i := len(cursor.Stack) - 1
		frame, names := &cursor.Stack[i], frames[i]
		if cursor.Depth != nil && frame.Phase == 1 && pathDepth(frame.Path)-pathDepth(folder) >= *cursor.Depth {
			cursor.DepthLimited = cursor.DepthLimited || len(names.dirs) > 0
			cursor.Stack, frames = cursor.Stack[:i], frames[:i]
			continue
		}
		group, after := names.dirs, frame.After
		if frame.Phase == 1 {
			after = frame.AfterDir
		} else if *frame.Group == 1 {
			group = names.files
		}
		index := sort.Search(len(group), func(i int) bool { return group[i] > after })
		if index == len(group) {
			switch {
			case frame.Phase == 1:
				cursor.Stack, frames = cursor.Stack[:i], frames[:i]
			case *frame.Group == 0:
				one := 1
				frame.Group, frame.After = &one, ""
			default:
				frame.Phase, frame.Group, frame.After = 1, nil, ""
			}
			continue
		}
		if visited >= args.EntryBudget || visited > 0 && time.Since(start).Seconds() >= args.PageSeconds {
			break
		}
		if visited > 0 {
			if err := checkpoint(); err != nil {
				return nil, err
			}
		}
		name := group[index]
		relative := path.Join(frame.Path, name)
		visited++
		if frame.Phase == 1 {
			frame.AfterDir = name
		} else {
			frame.After = name
		}
		real, err := jail.Resolve(relative)
		if err != nil || searchPath(ctx, principal, track, real) != nil {
			continue
		}
		if frame.Phase == 1 {
			child := firstFrame(relative)
			cursor.Stack = append(cursor.Stack, child)
			if err := checkpoint(); err != nil {
				return nil, err
			}
			names, err := scanFrame(ctx, jail, child, principal, track, startPath, first)
			if err != nil {
				return nil, err
			}
			frames = append(frames, names)
			continue
		}
		if !matchGlob(folder, relative, patterns) {
			continue
		}
		if cursor.Remaining > 0 {
			cursor.Remaining--
		} else if len(hits) < *args.Limit {
			hits = append(hits, relative)
			cursor.Position++
		} else {
			cursor.Pending = &relative
			break
		}
	}
	return searchPage(cursor, hits)
}

func searchPage(cursor searchCursor, hits []string) (searchResult, error) {
	out := searchResult{Paths: hits, DepthLimited: cursor.DepthLimited}
	if len(cursor.Stack) > 0 || cursor.Pending != nil {
		raw, err := json.Marshal(cursor)
		if err != nil {
			return searchResult{}, err
		}
		token := base64.RawURLEncoding.EncodeToString(raw)
		out.More, out.NextOffset, out.Continuation = true, &cursor.Position, &token
	}
	return out, nil
}

func searchPath(ctx context.Context, principal authority.Principal, track, relative string) error {
	if ctx.Value(readAuthorizationKey{}) != nil {
		return readPath(ctx, principal, track, "search", relative, false)
	}
	return protected(principal, track, relative)
}
