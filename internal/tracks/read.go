package tracks

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	defaultPage = 256 << 10
	// maxPage bounds one read. A binary page is returned twice as base64.
	maxPage      = 3 << 20
	defaultList  = 500
	maxReadFiles = 50
)

// Text is a plain-text result, as opposed to a JSON value.
type Text string

// viewerPath turns the part of a viewer link after VIEWER_URL/ into a path.
func (op *operation) viewerPath(link string) (string, error) {
	link, _, _ = strings.Cut(link, "?")
	link, _, _ = strings.Cut(link, "#")
	folder, rel, _ := strings.Cut(link, "/")
	if folder != op.track.Name {
		return "", Problem(fmt.Sprintf("This viewer link is in folder %q, not %q.", folder, op.track.Name))
	}
	decoded, err := url.PathUnescape(rel)
	if err != nil || !utf8.ValidString(decoded) {
		return "", Problem("The viewer link path is not valid.")
	}
	return decoded, nil
}

func (op *operation) read(ctx context.Context, raw json.RawMessage) (any, error) {
	switch op.route.Verb {
	case "read_files":
		return op.readFiles(ctx, raw)
	case "search":
		return op.search(ctx, raw)
	case "list":
		return op.list(ctx, raw)
	case "info":
		return op.info(ctx, raw)
	}
	args := struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		Length *int64 `json:"length"`
	}{}
	if err := decode(raw, &args, "path"); err != nil {
		return nil, err
	}
	if args.Offset < 0 {
		return nil, fmt.Errorf("%w: offset must not be negative", ErrArguments)
	}
	if op.route.Verb == "read_binary" {
		length, err := pageLength(args.Length, maxPage)
		if err != nil {
			return nil, err
		}
		return op.readBinary(ctx, args.Path, args.Offset, length)
	}
	length, err := pageLength(args.Length, defaultPage)
	if err != nil {
		return nil, err
	}
	return op.readText(ctx, args.Path, args.Offset, length)
}

func pageLength(length *int64, fallback int64) (int64, error) {
	if length == nil {
		return fallback, nil
	}
	if *length < 1 {
		return 0, fmt.Errorf("%w: length and limit must be positive", ErrArguments)
	}
	return min(*length, maxPage), nil
}

// existing cleans and checks a path that must exist. It never follows a link.
func (op *operation) existing(ctx context.Context, input string) (string, os.FileInfo, error) {
	rel, err := op.relative(input)
	if err != nil {
		return "", nil, err
	}
	if err := op.allowed(ctx, rel); err != nil {
		return "", nil, err
	}
	info, err := op.jail.lstat(rel)
	return rel, info, err
}

func (op *operation) readText(ctx context.Context, input string, offset, length int64) (any, error) {
	rel, _, err := op.existing(ctx, input)
	if err != nil {
		return nil, err
	}
	file, err := op.jail.open(rel, false)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// Read a little further so a page never splits a character.
	data, err := readAll(ctx, io.NewSectionReader(file, offset, length+utf8.UTFMax))
	if err != nil {
		return nil, err
	}
	end := int(min(length, int64(len(data))))
	for end < len(data) && end < int(length)+utf8.UTFMax-1 && !utf8.RuneStart(data[end]) {
		end++
	}
	content := string(bytes.ToValidUTF8(data[:end], []byte("\uFFFD")))
	if end < len(data) {
		content += fmt.Sprintf("\n[truncated: read on with offset=%d]", offset+int64(end))
	}
	return Text(content), nil
}

func (op *operation) readBinary(ctx context.Context, input string, offset, length int64) (any, error) {
	rel, _, err := op.existing(ctx, input)
	if err != nil {
		return nil, err
	}
	file, err := op.jail.open(rel, false)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	data, err := readAll(ctx, io.NewSectionReader(file, offset, length))
	if err != nil {
		return nil, err
	}
	var next *int64
	if position := offset + int64(len(data)); position < info.Size() {
		next = &position
	}
	return map[string]any{"content_base64": base64.StdEncoding.EncodeToString(data), "offset": offset,
		"size": info.Size(), "next_offset": next, "eof": next == nil}, nil
}

func (op *operation) readFiles(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Paths  []string `json:"paths"`
		Length *int64   `json:"length"`
	}
	if err := decode(raw, &args, "paths"); err != nil {
		return nil, err
	}
	length, err := pageLength(args.Length, defaultPage)
	if err != nil {
		return nil, err
	}
	if len(args.Paths) == 0 || len(args.Paths) > maxReadFiles {
		return nil, fmt.Errorf("%w: paths needs 1 to %d entries", ErrArguments, maxReadFiles)
	}
	files := make([]map[string]string, 0, len(args.Paths))
	for _, input := range args.Paths {
		record := map[string]string{"path": input}
		value, err := op.readText(ctx, input, 0, length)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var problem Problem
		switch {
		case err == nil:
			record["content"] = string(value.(Text))
		case errors.As(explain(err), &problem):
			record["error"] = string(problem)
		default:
			record["error"] = "File access refused."
		}
		files = append(files, record)
	}
	return map[string]any{"files": files}, nil
}

type entry struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Size     int64  `json:"size"`
	Modified string `json:"modified"`
}

func describe(name string, info os.FileInfo) entry {
	kind := "file"
	if info.Mode()&os.ModeSymlink != 0 {
		kind = "link"
	} else if info.IsDir() {
		kind = "dir"
	}
	return entry{name, kind, info.Size(), info.ModTime().UTC().Format("2006-01-02T15:04:05Z07:00")}
}

func (op *operation) info(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Path string `json:"path"`
	}
	if err := decode(raw, &args, "path"); err != nil {
		return nil, err
	}
	rel, info, err := op.existing(ctx, args.Path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return map[string]bool{"exists": false}, nil
	}
	if err != nil {
		return nil, err
	}
	name := path.Base(rel)
	if rel == "." {
		name = op.track.Name
	}
	return struct {
		entry
		Exists bool `json:"exists"`
	}{describe(name, info), true}, nil
}

func (op *operation) list(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		Limit  *int64 `json:"limit"`
	}
	if err := decode(raw, &args); err != nil {
		return nil, err
	}
	limit, err := pageLength(args.Limit, defaultList)
	if err != nil || args.Offset < 0 {
		return nil, fmt.Errorf("%w: limit must be positive and offset must not be negative", ErrArguments)
	}
	rel, _, err := op.existing(ctx, args.Path)
	if err != nil {
		return nil, err
	}
	visible, err := op.children(ctx, rel)
	if err != nil {
		return nil, err
	}
	start := min(args.Offset, int64(len(visible)))
	end := min(start+limit, int64(len(visible)))
	entries := make([]entry, 0, end-start)
	for _, child := range visible[start:end] {
		entries = append(entries, describe(child.Name(), child))
	}
	var next *int64
	if end < int64(len(visible)) {
		next = &end
	}
	return map[string]any{"entries": entries, "more": next != nil, "next_offset": next}, nil
}

// children returns the entries of a directory the caller may see, in name
// order. A link shows only when it resolves to a place the caller may read.
func (op *operation) children(ctx context.Context, rel string) ([]os.FileInfo, error) {
	directory, err := op.jail.open(rel, true)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	infos, err := directory.Readdir(-1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(infos, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
	visible := infos[:0]
	for _, info := range infos {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		full := path.Join(rel, info.Name())
		if op.allowed(ctx, full) != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if target, err := op.jail.resolve(full); err != nil || op.allowed(ctx, target) != nil {
				continue
			}
		}
		visible = append(visible, info)
	}
	return visible, nil
}
