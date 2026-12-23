package tracks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
)

// ErrParentMissing names a target whose parent folder is absent. It replaces
// the raw syscall text ("statat ...: no such file or directory") a caller
// cannot act on, and still satisfies errors.Is(err, os.ErrNotExist).
var ErrParentMissing error = parentMissing{}

type parentMissing struct{}

func (parentMissing) Error() string        { return "parent folder does not exist" }
func (parentMissing) Is(target error) bool { return target == os.ErrNotExist }

// rawMissing reports an ENOENT that still carries the syscall wrapper.
func rawMissing(err error) bool {
	var pathErr *os.PathError
	var syscallErr *os.SyscallError
	var linkErr *os.LinkError
	return errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrParentMissing) &&
		(errors.As(err, &pathErr) || errors.As(err, &syscallErr) || errors.As(err, &linkErr))
}

// explainMissing turns a raw ENOENT from a read or delete into "parent folder
// does not exist" or "path does not exist". It reads only the caller's own
// path argument under the track root and never follows a link.
func (e *Engine) explainMissing(ctx context.Context, route Route, root string, raw json.RawMessage, err error) error {
	// The read handlers already say "not found: '<path>'"; only a missing
	// parent folder is worth naming there.
	notFound := err != nil && route.Mode == Read && strings.HasPrefix(err.Error(), "not found: ")
	if err == nil || !rawMissing(err) && !notFound || errors.Is(err, ErrUnknown) {
		return err
	}
	clean := errors.New("path does not exist")
	var args struct {
		Path   string `json:"path"`
		Source string `json:"source"`
	}
	_ = json.Unmarshal(raw, &args)
	target := args.Path
	if target == "" {
		target = args.Source
	}
	if rel, relErr := e.relative(route, target); relErr == nil && rel != "." {
		missing, _ := RunIO(ctx, e.cfg.Timeout, "filesystem deadline exceeded while checking the parent",
			e.slots, func(context.Context) (bool, error) {
				jail, err := OpenJail(root)
				if err != nil {
					return false, err
				}
				defer jail.Close()
				info, err := jail.LstatDirect(path.Dir(rel))
				return errors.Is(err, os.ErrNotExist) || err == nil && !info.IsDir(), nil
			})
		if missing {
			clean = ErrParentMissing
		}
	}
	if notFound && clean != ErrParentMissing {
		return err
	}
	if IsNotApplied(err) {
		return NotApplied(clean)
	}
	return clean
}

// WriteSetNamespace is the w<10 hex> name Python's modules/files.serve_writes
// gave one live write set: the first ten hex digits of the sha256 of the
// sorted, unique granted paths joined by NUL.
func WriteSetNamespace(grant []string) string {
	if len(grant) == 0 {
		return ""
	}
	grant = slices.Clone(grant)
	slices.Sort(grant)
	grant = slices.Compact(grant)
	return "w" + digest([]byte(strings.Join(grant, "\x00")))[:10]
}
