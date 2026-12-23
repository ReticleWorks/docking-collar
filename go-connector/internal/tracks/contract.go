package tracks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
)

// HandlerFunc takes a fresh, admitted principal from the MCP dispatcher.
type HandlerFunc = func(context.Context, authority.Principal, json.RawMessage) (any, error)

// ErrFallback distinguishes unsupported inputs from permission failures.
var ErrFallback = errors.New("unsupported filesystem input")

// Text describes a FastMCP plain-text result. Annotated string tools also
// include the marked text under structuredContent.result.
type Text struct {
	Value      string
	Structured bool
}

var ErrArguments = errors.New("invalid file arguments")

// Decode validates argument field names and JSON types before dispatch.
func Decode(raw json.RawMessage, dst any, required []string, optional ...string) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%w: %v", ErrArguments, err)
		}
	}()
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return errors.New("arguments must be an object")
	}
	for name, value := range fields {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return fmt.Errorf("unexpected argument %q", name)
		}
		if bytes.Equal(value, []byte("null")) && !slices.Contains([]string{"length", "limit", "depth"}, name) {
			return fmt.Errorf("%s must not be null", name)
		}
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("%s is required", name)
		}
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("invalid argument type")
	}
	return nil
}

type deadlineError string

func (e deadlineError) Error() string { return string(e) }

// RunIO bounds caller wait and in-flight filesystem work. A syscall on a
// stalled mount may outlive its request and retains a slot until it returns.
func RunIO[T any](ctx context.Context, timeout time.Duration, timeoutMessage string, slots chan struct{}, work func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var zero T
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return zero, deadlineError(timeoutMessage)
	}
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-slots }()
		if err := ctx.Err(); err != nil {
			done <- result{err: err}
			return
		}
		out, err := work(ctx)
		done <- result{out, err}
	}()
	select {
	case <-ctx.Done():
		return zero, deadlineError(timeoutMessage)
	case out := <-done:
		if ctx.Err() != nil {
			return zero, deadlineError(timeoutMessage)
		}
		return out.value, out.err
	}
}

// UTF8Replace uses the same replacement boundaries as Python's UTF-8 decoder.
func UTF8Replace(data []byte) string {
	if bytes.IndexFunc(data, func(r rune) bool { return r == '\uFFFD' }) < 0 {
		return string(data)
	}
	var out bytes.Buffer
	for len(data) > 0 {
		n := utf8Width(data)
		if n > 0 {
			out.Write(data[:n])
		} else {
			n = -n
			out.WriteRune('\uFFFD')
		}
		data = data[n:]
	}
	return out.String()
}

// A negative width consumes the valid prefix of an invalid sequence.
func utf8Width(b []byte) int {
	c := b[0]
	switch {
	case c < 0x80:
		return 1
	case c < 0xc2 || c > 0xf4:
		return -1
	}
	width := 2
	if c >= 0xe0 {
		width = 3
	}
	if c >= 0xf0 {
		width = 4
	}
	for i := 1; i < width; i++ {
		if i >= len(b) || b[i] < 0x80 || b[i] > 0xbf {
			return -i
		}
		if i == 1 && (c == 0xe0 && b[i] < 0xa0 || c == 0xed && b[i] >= 0xa0 ||
			c == 0xf0 && b[i] < 0x90 || c == 0xf4 && b[i] >= 0x90) {
			return -1
		}
	}
	return width
}

// ReadAll checks cancellation between filesystem reads.
func ReadAll(ctx context.Context, reader io.Reader) ([]byte, error) {
	return io.ReadAll(contextReader{ctx, reader})
}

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
