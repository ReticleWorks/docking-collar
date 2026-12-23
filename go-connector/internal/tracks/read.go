package tracks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
)

const defaultPage = 256 << 10

func (s *Reader) do(ctx context.Context, principal authority.Principal, jail *Jail, track, action, rel string, args readArgs) (any, error) {
	clean := path.Clean(rel)
	real := clean
	var err error
	if s.config.Strict {
		_, err = jail.LstatDirect(clean)
	} else {
		real, err = jail.Resolve(clean)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		if action == "info" {
			return map[string]bool{"exists": false}, nil
		}
		return nil, notFound(rel)
	}
	if err != nil {
		return nil, fileError(err)
	}
	if err := s.readPath(ctx, principal, track, action, real); err != nil {
		return nil, err
	}
	switch action {
	case "info":
		info, err := jail.LstatDirect(real)
		if err != nil {
			return nil, fileError(err)
		}
		name := path.Base(real)
		if real == "." {
			name = filepath.Base(jail.base)
		}
		return struct {
			entry
			Exists bool `json:"exists"`
		}{describe(name, info), true}, nil
	case "list":
		return s.list(ctx, principal, jail, track, real, args)
	default:
		return read(ctx, jail, real, args)
	}
}

var ErrMissing = errors.New("file not found")

func notFound(string) error {
	return ErrMissing
}

func fileError(err error) error {
	// Never surface absolute mount paths from os.PathError.
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		if errors.Is(err, syscall.ELOOP) {
			return ErrSymlink
		}
		return errors.New("file-track I/O failed")
	}
	return err
}

func read(ctx context.Context, jail *Jail, relative string, args readArgs) (Text, error) {
	file, err := jail.OpenDirect(relative, false)
	if err != nil {
		return Text{}, fileError(err)
	}
	defer file.Close()
	if args.Offset < 0 {
		return Text{}, errors.New("offset must be a non-negative integer")
	}
	offset := args.Offset
	length := int64(defaultPage)
	if args.Length != nil {
		length = *args.Length
	}
	const maxInt64 = int64(1<<63 - 1)
	window := min(length, maxInt64-4) + 4
	var data []byte
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return Text{}, fileError(err)
	}
	data, err = ReadAll(ctx, io.LimitReader(file, window))
	if err != nil {
		return Text{}, fileError(err)
	}
	end := int(min(length, int64(len(data))))
	stop := min(len(data), end+3)
	for end < stop && data[end]&0xc0 == 0x80 {
		end++
	}
	content := UTF8Replace(data[:end])
	if end < len(data) {
		content += fmt.Sprintf("\n[truncated: read on with offset=%d]", offset+int64(end))
	}
	return Text{Value: content, Structured: true}, nil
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
	return entry{name, kind, info.Size(), info.ModTime().UTC().Format("2006-01-02T15:04:05-07:00")}
}

type listing struct {
	Entries    []entry `json:"entries"`
	More       bool    `json:"more"`
	NextOffset *int64  `json:"next_offset"`
}

func (s *Reader) list(ctx context.Context, principal authority.Principal, jail *Jail, track, real string, args readArgs) (listing, error) {
	out := listing{Entries: []entry{}}
	if args.Offset < 0 {
		return out, errors.New("offset must be non-negative")
	}
	parent, leaf, err := jail.parent(real)
	if err != nil {
		return out, fileError(err)
	}
	defer parent.Close()
	dir, err := openDirectory(parent, leaf)
	if err != nil {
		return out, fileError(err)
	}
	defer dir.Close()
	stream, err := dir.Open(".")
	if err != nil {
		return out, fileError(err)
	}
	if err := jail.checkOpenPath(stream, real); err != nil {
		stream.Close()
		return out, err
	}
	names, err := stream.Readdirnames(-1)
	stream.Close()
	if err != nil {
		return out, fileError(err)
	}
	slices.Sort(names)
	var position int64
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		relative := path.Join(real, name)
		if PrivateEntry(strings.ToLower(name)) {
			continue
		}
		var info os.FileInfo
		if s.readPath(ctx, principal, track, "list", relative) != nil {
			continue
		}
		info, err = dir.Lstat(name)
		if err != nil {
			return out, fileError(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := jail.Resolve(relative)
			if err != nil || s.readPath(ctx, principal, track, "list", target) != nil {
				continue
			}
		}
		position++
		if position <= args.Offset {
			continue
		}
		if args.Length != nil && int64(len(out.Entries)) >= *args.Length {
			next := position - 1
			out.More, out.NextOffset = true, &next
			break
		}
		out.Entries = append(out.Entries, describe(name, info))
	}
	return out, nil
}

func (s *Reader) batch(ctx context.Context, principal authority.Principal, track, root string, raw json.RawMessage) (any, error) {
	var args struct {
		Paths  []*string `json:"paths"`
		Length *int64    `json:"length"`
	}
	if err := Decode(raw, &args, []string{"paths"}, "length"); err != nil {
		return nil, err
	}
	out := make([]map[string]string, 0, len(args.Paths))
	if len(args.Paths) == 0 {
		return map[string]any{"files": out}, nil
	}
	jail, rootErr := OpenJail(root)
	if rootErr == nil {
		defer jail.Close()
	}
	for _, item := range args.Paths {
		if item == nil {
			return nil, errors.New("paths must contain strings")
		}
		input := *item
		record := map[string]string{"path": input}
		rel, err := s.relative(track, root, input, true)
		if err == nil {
			err = s.readPath(ctx, principal, track, "read", path.Clean(rel))
		}
		if err == nil {
			err = validLength(args.Length)
		}
		if err == nil {
			err = rootErr
		}
		if err == nil {
			var payload any
			payload, err = s.do(ctx, principal, jail, track, "read", rel, readArgs{Length: args.Length})
			if err == nil {
				record["content"] = payload.(Text).Value
			}
		}
		if errors.Is(err, ErrFallback) {
			return nil, ErrFallback
		}
		if errors.Is(err, authority.ErrRefused) {
			record["error"] = "File access refused."
		} else if err != nil {
			record["error"] = err.Error()
		}
		out = append(out, record)
	}
	return map[string]any{"files": out}, nil
}
