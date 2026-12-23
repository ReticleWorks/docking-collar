package tracks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
)

// BinaryPage is the largest read_binary page in bytes. MCP returns two base64 copies.
const BinaryPage = 3 << 20

func (e *Engine) read(ctx context.Context, c Caller, r Route, j *Jail, raw json.RawMessage) (any, error) {
	if r.Verb != "read_binary" {
		return nil, errors.New("filesystem read implementation unavailable")
	}
	var a struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		Length *int64 `json:"length"`
	}
	if err := Decode(raw, &a, []string{"path"}, "offset", "length"); err != nil {
		return nil, err
	}
	// The schema says minimum 0: a negative offset is refused before any
	// file is opened, never clamped to the start of the file.
	if a.Offset < 0 {
		return nil, errors.New("offset must be a non-negative integer")
	}
	if a.Length != nil && *a.Length <= 0 {
		return nil, errors.New("length must be positive")
	}
	rel, err := e.target(ctx, c, r, a.Path)
	if err != nil {
		return nil, err
	}
	f, err := j.OpenDirect(rel, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := a.Offset
	n := int64(BinaryPage)
	if a.Length != nil {
		n = min(*a.Length, BinaryPage)
	}
	data, err := ReadAll(ctx, io.NewSectionReader(f, offset, n))
	if err != nil {
		return nil, err
	}
	var next *int64
	if pos := offset + int64(len(data)); pos < info.Size() {
		next = &pos
	}
	return map[string]any{"content_base64": base64.StdEncoding.EncodeToString(data), "offset": offset, "size": info.Size(),
		"next_offset": next, "eof": next == nil}, nil
}
