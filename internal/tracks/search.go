package tracks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"time"
)

const (
	defaultHits   = 200
	maxHits       = 1000
	searchEntries = 5000
	searchTime    = 3 * time.Second
	maxGlobParts  = 16
)

// errPageFull ends a search page before the walk is complete.
var errPageFull = errors.New("search page is full")

// walk visits a subtree in a fixed order. The last visited path is enough to
// resume, and it carries no authority: every entry is checked again.
type walk struct {
	op      *operation
	base    string
	glob    []string
	depth   int
	limit   int
	expires time.Time
	visited int
	last    string
	hits    []string
}

func (op *operation) search(ctx context.Context, raw json.RawMessage) (any, error) {
	args := struct {
		Pattern      string `json:"pattern"`
		Depth        *int   `json:"depth"`
		Limit        *int   `json:"limit"`
		Continuation string `json:"continuation"`
	}{}
	if err := decode(raw, &args, "pattern"); err != nil {
		return nil, err
	}
	w := walk{op: op, limit: defaultHits, expires: time.Now().Add(searchTime), hits: []string{}}
	if args.Limit != nil {
		w.limit = min(*args.Limit, maxHits)
	}
	if args.Depth != nil {
		w.depth = *args.Depth
	}
	if w.limit < 1 || args.Depth != nil && w.depth < 1 {
		return nil, fmt.Errorf("%w: limit and depth must be positive", ErrArguments)
	}
	pattern, err := op.relative(args.Pattern)
	if err != nil {
		return nil, err
	}
	w.base, w.glob, err = splitGlob(pattern)
	if err != nil {
		return nil, err
	}
	if err := op.allowed(ctx, w.base); err != nil {
		return nil, err
	}
	var after []string
	if args.Continuation != "" {
		w.last = args.Continuation
		after = strings.Split(args.Continuation, "/")
	}
	err = w.directory(ctx, "", after, 1)
	if err != nil && !errors.Is(err, errPageFull) {
		return nil, err
	}
	out := map[string]any{"paths": w.hits, "more": err != nil}
	if err != nil {
		out["continuation"] = w.last
	}
	return out, nil
}

// directory visits the entries of base/rel that come after the resume point.
func (w *walk) directory(ctx context.Context, rel string, after []string, level int) error {
	children, err := w.op.children(ctx, path.Join(w.base, rel))
	if err != nil {
		return err
	}
	for _, info := range children {
		name := info.Name()
		inside := path.Join(rel, name)
		var rest []string
		if len(after) > 0 {
			if name < after[0] {
				continue
			}
			if name == after[0] {
				rest = after[1:]
			}
		}
		if len(after) == 0 || name != after[0] {
			if w.visited >= searchEntries || len(w.hits) >= w.limit || w.visited > 0 && time.Now().After(w.expires) {
				return errPageFull
			}
			w.visited++
			w.last = inside
			if matchParts(w.glob, strings.Split(inside, "/")) {
				w.hits = append(w.hits, path.Join(w.base, inside))
			}
		}
		if !info.IsDir() || w.depth > 0 && level >= w.depth {
			continue
		}
		err := w.directory(ctx, inside, rest, level+1)
		// A directory that disappears or cannot be read must not end the search.
		if err != nil && (errors.Is(err, errPageFull) || ctx.Err() != nil) {
			return err
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			return err
		}
	}
	return nil
}

// splitGlob separates the literal leading folder from the pattern. The pattern
// matches at any depth below that folder.
func splitGlob(pattern string) (string, []string, error) {
	if pattern == "." {
		return "", nil, fmt.Errorf("%w: pattern is empty", ErrArguments)
	}
	parts := strings.Split(pattern, "/")
	cut := len(parts) - 1
	for i, part := range parts {
		if strings.ContainsAny(part, "*?[") {
			cut = i
			break
		}
	}
	base := path.Join(parts[:cut]...)
	if base == "" {
		base = "."
	}
	glob := []string{"**"}
	for _, part := range parts[cut:] {
		if part == "**" && glob[len(glob)-1] == "**" {
			continue
		}
		part = strings.ReplaceAll(part, "[!", "[^")
		if _, err := path.Match(part, ""); err != nil {
			return "", nil, fmt.Errorf("%w: pattern has an invalid [ ] group", ErrArguments)
		}
		glob = append(glob, part)
	}
	if len(glob) > maxGlobParts {
		return "", nil, fmt.Errorf("%w: pattern has too many parts", ErrArguments)
	}
	if glob[len(glob)-1] == "**" {
		glob = append(glob, "*") // "notes/**" lists everything below notes
	}
	return base, glob, nil
}

// matchParts matches whole path components. "**" stands for any number of them.
func matchParts(glob, parts []string) bool {
	g, p, star, resume := 0, 0, -1, 0
	for p < len(parts) {
		if g < len(glob) && glob[g] == "**" {
			star, resume = g, p
			g++
			continue
		}
		if g < len(glob) {
			if ok, _ := path.Match(glob[g], parts[p]); ok {
				g++
				p++
				continue
			}
		}
		if star < 0 {
			return false
		}
		resume++
		g, p = star+1, resume
	}
	for g < len(glob) && glob[g] == "**" {
		g++
	}
	return g == len(glob)
}
