package tracks

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"syscall"
	"unicode/utf8"
)

const maxFile = 64 << 20

var ErrCAS = errors.New("current sha256 does not match expected_sha256")

// ErrTrash is a refusal to move anything into the track trash: it could not
// be created, or it is not a private directory. It is raised before the first
// move, so it is always NotApplied, and repeating the call cannot help.
var ErrTrash = errors.New("trash is not private")
var ErrUnknown = errors.New("filesystem outcome UNKNOWN; inspect the action receipt")

type edit struct {
	Old *string `json:"oldText"`
	New *string `json:"newText"`
}
type fileArgs struct {
	Path     string  `json:"path"`
	Content  string  `json:"content"`
	Base64   string  `json:"content_base64"`
	Expected *string `json:"expected_sha256"`
	Edits    []edit  `json:"edits"`
	DryRun   bool    `json:"dryRun"`
}
type pathsArgs struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type image struct {
	data []byte
	info os.FileInfo
}

func (i image) digest() string {
	if i.info == nil {
		return ""
	}
	return digest(i.data)
}

func snapshot(ctx context.Context, j *Jail, rel string) (image, error) {
	f, err := j.OpenDirect(rel, false)
	if errors.Is(err, os.ErrNotExist) {
		// A missing parent is an error for file operations other than the
		// creating writes, which make it first (see missingParents).
		if info, e := j.LstatDirect(path.Dir(rel)); errors.Is(e, os.ErrNotExist) {
			return image{}, ErrParentMissing
		} else if e != nil {
			return image{}, e
		} else if !info.IsDir() {
			return image{}, errors.New("parent is not a directory")
		}
		return image{}, nil
	}
	if err != nil {
		return image{}, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return image{}, err
	}
	body, err := ReadAll(ctx, io.LimitReader(f, maxFile+1))
	if err != nil {
		return image{}, err
	}
	if len(body) > maxFile {
		return image{}, errors.New("file exceeds mutation byte limit")
	}
	after, err := f.Stat()
	if err != nil || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) ||
		int64(len(body)) != after.Size() {
		return image{}, errors.New("file changed while reading")
	}
	return image{body, before}, nil
}

func (e *Engine) mutate(ctx context.Context, caller Caller, r Route, j *Jail, raw json.RawMessage) (any, error) {
	if e.cfg.Ledger == nil || caller.ActionID == "" {
		return nil, errors.New("durable action intent required")
	}
	var args fileArgs
	switch r.Verb {
	case "transcript", "work_note":
		if e.cfg.Notes == nil {
			return nil, errors.New("assigned note target unavailable")
		}
		notes, err := e.cfg.Notes(ctx, caller, r.Verb, raw)
		if err != nil {
			return nil, err
		}
		return e.writeNotes(ctx, caller, r, j, notes)
	case "move_file", "move_dir", "copy_file":
		var a pathsArgs
		if err := Decode(raw, &a, []string{"source", "destination"}); err != nil {
			return nil, err
		}
		return e.move(ctx, caller, r, j, a)
	case "delete_files", "delete_file", "delete_dir":
		return e.remove(ctx, caller, r, j, raw)
	case "make_dir":
		if err := Decode(raw, &args, []string{"path"}); err != nil {
			return nil, err
		}
		rel, err := e.target(ctx, caller, r, args.Path)
		if err != nil {
			return nil, err
		}
		return e.mkdir(ctx, caller, r, j, rel)
	case "write_files":
		return e.putBatch(ctx, caller, r, j, raw)
	}
	required := map[string]string{"write_file": "content", "append_file": "content", "upload_file": "content_base64", "edit_file": "edits"}[r.Verb]
	if required == "" {
		return nil, errors.New("unsupported filesystem mutation")
	}
	if err := decodeCAS(raw, &args, []string{"path", required}, "dryRun"); err != nil {
		return nil, err
	}
	rel, err := e.target(ctx, caller, r, args.Path)
	if err != nil {
		return nil, err
	}
	return e.put(ctx, caller, r, j, rel, args, r.Verb == "append_file", nil)
}

func decodeCAS(raw json.RawMessage, dst any, required []string, options ...string) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return errors.New("arguments must be an object")
	}
	if bytes.Equal(fields["expected_sha256"], []byte("null")) {
		delete(fields, "expected_sha256")
		raw, _ = json.Marshal(fields)
	}
	return Decode(raw, dst, required, append(options, "expected_sha256")...)
}

func (e *Engine) putBatch(ctx context.Context, caller Caller, r Route, j *Jail, raw json.RawMessage) (any, error) {
	var a struct {
		Files []json.RawMessage `json:"files"`
	}
	if err := Decode(raw, &a, []string{"files"}); err != nil {
		return nil, err
	}
	if len(a.Files) == 0 || len(a.Files) > 100 {
		return nil, errors.New("files needs 1–100 entries")
	}
	type item struct {
		a    fileArgs
		path string
		old  image
	}
	items := make([]item, 0, len(a.Files))
	seen := map[string]bool{}
	created := map[string]bool{}
	var parents []string
	total := 0
	var changes []Change
	for _, row := range a.Files {
		var a fileArgs
		if err := decodeCAS(row, &a, []string{"path", "content"}); err != nil {
			return nil, err
		}
		rel, err := e.target(ctx, caller, r, a.Path)
		if err != nil {
			return nil, err
		}
		if seen[rel] {
			return nil, errors.New("duplicate batch target")
		}
		seen[rel] = true
		old, err := snapshot(ctx, j, rel)
		if errors.Is(err, ErrParentMissing) || created[path.Dir(rel)] {
			var missing []string
			missing, err = missingParents(j, path.Dir(rel), created)
			parents = append(parents, missing...)
			old = image{}
		}
		if err != nil {
			return nil, err
		}
		if a.Expected != nil && (old.info == nil || *a.Expected != old.digest()) {
			return nil, ErrCAS
		}
		total += len(old.data) + len(a.Content)
		if total > maxFile {
			return nil, errors.New("batch exceeds mutation byte limit")
		}
		items = append(items, item{a, rel, old})
		changes = append(changes, Change{Target: Target{r, rel}, Before: old.digest(), After: digest([]byte(a.Content)), Preimage: old.data})
	}
	changes = append(parentChanges(r, parents), changes...)
	return e.effect(ctx, caller, changes, func() (any, error) {
		if err := makeParents(ctx, j, parents); err != nil {
			return nil, err
		}
		out := make([]any, 0, len(items))
		for i, item := range items {
			data := []byte(item.a.Content)
			if err := replace(ctx, j, item.path, item.old, data); err != nil {
				if (i > 0 || len(parents) > 0) && IsNotApplied(err) {
					// Earlier files were swapped: the batch as a whole is
					// partial, never "not applied".
					return nil, errors.Unwrap(err)
				}
				return nil, err
			}
			result := fileResult(item.path, data)
			out = append(out, result)
		}
		return map[string]any{"files": out, "written": len(out), "failed": 0}, nil
	})
}

func (e *Engine) put(ctx context.Context, c Caller, r Route, j *Jail, rel string, a fileArgs, appendText bool, copied []byte) (any, error) {
	old, err := snapshot(ctx, j, rel)
	var parents []string
	if errors.Is(err, ErrParentMissing) && createsParents(r.Verb) && copied == nil {
		parents, err = missingParents(j, path.Dir(rel), nil)
	}
	if err != nil {
		return nil, err
	}
	if a.Expected != nil && (old.info == nil || *a.Expected != old.digest()) {
		return nil, ErrCAS
	}
	data := []byte(a.Content)
	switch {
	case copied != nil:
		if old.info != nil {
			return nil, os.ErrExist
		}
		data = copied
	case r.Verb == "upload_file":
		if strings.ContainsAny(a.Base64, "\r\n") {
			return nil, errors.New("invalid base64")
		}
		data, err = base64.StdEncoding.Strict().DecodeString(a.Base64)
		if err != nil {
			return nil, errors.New("invalid base64")
		}
	case r.Verb == "edit_file":
		if old.info == nil || !utf8.Valid(old.data) || len(a.Edits) == 0 {
			return nil, errors.New("edit needs an existing UTF-8 file and edits")
		}
		data = bytes.Clone(old.data)
		for _, ed := range a.Edits {
			if ed.Old == nil || *ed.Old == "" || ed.New == nil || bytes.Count(data, []byte(*ed.Old)) != 1 {
				return nil, errors.New("oldText must match exactly once")
			}
			data = bytes.Replace(data, []byte(*ed.Old), []byte(*ed.New), 1)
			if len(data) > maxFile {
				return nil, errors.New("file exceeds mutation byte limit")
			}
		}
	case appendText:
		data = append(bytes.Clone(old.data), data...)
	}
	if len(data) > maxFile {
		return nil, errors.New("file exceeds mutation byte limit")
	}
	result := fileResult(rel, data)
	if a.DryRun {
		if r.Verb != "edit_file" {
			return nil, errors.New("dryRun is available only for edits")
		}
		result["dryRun"] = true
		return result, nil
	}
	changes := append(parentChanges(r, parents), Change{Target: Target{r, rel}, Before: old.digest(), After: digest(data), Preimage: old.data})
	return e.effect(ctx, c, changes, func() (any, error) {
		if err := makeParents(ctx, j, parents); err != nil {
			return nil, err
		}
		err := replace(ctx, j, rel, old, data)
		if len(parents) > 0 && IsNotApplied(err) {
			// The parent folders were made: the write is partial, not "not applied".
			err = errors.Unwrap(err)
		}
		return result, err
	})
}

// createsParents reports the verbs that, like Python 's file worker
// (mkdir(parents=True, exist_ok=True)), make a missing parent folder first.
func createsParents(verb string) bool {
	return verb == "write_file" || verb == "append_file" || verb == "upload_file" || verb == "write_files"
}

// missingParents lists the folders of dir, outermost first, that do not exist
// yet. It never follows a link: an existing component that is not a directory
// (including a symlink) refuses the write.
func missingParents(j *Jail, dir string, seen map[string]bool) ([]string, error) {
	var missing []string
	var full string
	if dir == "." {
		return nil, nil
	}
	for part := range strings.SplitSeq(dir, "/") {
		full = path.Join(full, part)
		if seen[full] {
			continue
		}
		info, err := j.LstatDirect(full)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, full)
			if seen != nil {
				seen[full] = true
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("path component is not a directory")
		}
	}
	return missing, nil
}

// parentChanges journals the folders a write creates as make_dir targets.
func parentChanges(r Route, parents []string) []Change {
	var changes []Change
	for _, dir := range parents {
		changes = append(changes, Change{Target: Target{Route{r.Track, "make_dir", Write}, dir}})
	}
	return changes
}

func fileResult(rel string, data []byte) map[string]any {
	return map[string]any{"path": rel, "bytes_written": len(data), "sha256": digest(data)}
}

func sameImage(before, after image) bool {
	if before.info == nil || after.info == nil {
		return before.info == nil && after.info == nil
	}
	return os.SameFile(before.info, after.info) && before.info.ModTime().Equal(after.info.ModTime()) && bytes.Equal(before.data, after.data)
}

// replace atomically swaps rel to data. Every failure up to and including
// the link or rename is NotApplied: the staged copy is removed and the target
// is untouched. Only a failed directory sync after the swap is uncertain.
func replace(ctx context.Context, j *Jail, rel string, old image, data []byte) error {
	parent, err := openParent(j, rel)
	if err != nil {
		return NotApplied(err)
	}
	defer parent.Close()
	if err := swap(ctx, j, rel, parent, old, data); err != nil {
		return NotApplied(err)
	}
	return syncDir(parent)
}

func swap(ctx context.Context, j *Jail, rel string, parent *os.Root, old image, data []byte) error {
	name := path.Base(rel)
	stage := ".connector-stage-" + identifier()
	mode := stageMode(old)
	file, err := parent.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	defer parent.Remove(stage)
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	actual, err := snapshot(ctx, j, rel)
	if err != nil || !sameImage(old, actual) {
		return ErrCAS
	}
	if err := checkParent(j, rel, parent); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if old.info == nil {
		return parent.Link(stage, name)
	}
	return parent.Rename(stage, name)
}

// notApplied marks a failure that provably left every target unchanged.
type notApplied struct{ err error }

func (n notApplied) Error() string { return n.err.Error() }
func (n notApplied) Unwrap() error { return n.err }

// NotApplied wraps err as a failure before any effect.
func NotApplied(err error) error {
	if err == nil {
		return nil
	}
	return notApplied{err}
}

// IsNotApplied reports a failure that left every target unchanged.
func IsNotApplied(err error) bool {
	var n notApplied
	return errors.As(err, &n)
}

// Abandoner is an optional Ledger capability: it closes a prepared intent as
// refused (not applied) instead of unknown.
type Abandoner interface {
	Abandon(context.Context, Caller) error
}

func openParent(j *Jail, rel string) (*os.Root, error) {
	parent := path.Dir(rel)
	checked, err := j.OpenDirect(parent, true)
	if err != nil {
		return nil, err
	}
	defer checked.Close()
	root, err := j.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	before, bErr := checked.Stat()
	after, aErr := root.Stat(".")
	if bErr != nil || aErr != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, ErrSymlink
	}
	return root, nil
}

func checkParent(j *Jail, rel string, opened *os.Root) error {
	current, err := j.LstatDirect(path.Dir(rel))
	if err != nil {
		return err
	}
	previous, err := opened.Stat(".")
	if err != nil || !os.SameFile(current, previous) {
		return ErrSymlink
	}
	return nil
}

func identifier() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func (e *Engine) effect(ctx context.Context, c Caller, changes []Change, run func() (any, error)) (any, error) {
	return e.journalEffect(ctx, c, changes, run)
}

func (e *Engine) journalEffect(ctx context.Context, c Caller, changes []Change, run func() (any, error)) (any, error) {
	if err := e.cfg.Ledger.Prepare(ctx, c, changes); err != nil {
		return nil, err
	}
	result, err := run()
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cfg.Timeout)
	defer cancel()
	if err != nil && IsNotApplied(err) {
		// The effect provably did not happen (a stale preimage, a cancelled
		// request before the swap). Record it as refused so the caller sees a
		// definite refusal and the recovery sweep has nothing to expire.
		if abandon, ok := e.cfg.Ledger.(Abandoner); ok {
			if abandonErr := abandon.Abandon(finishCtx, c); abandonErr != nil {
				return result, errors.Join(ErrUnknown, err, abandonErr)
			}
			return result, err
		}
	}
	finishErr := e.cfg.Ledger.Finish(finishCtx, c, err == nil)
	if err != nil {
		return result, errors.Join(ErrUnknown, err, finishErr)
	}
	if finishErr != nil {
		return result, errors.Join(ErrUnknown, finishErr)
	}
	return result, nil
}

func (e *Engine) mkdir(ctx context.Context, c Caller, r Route, j *Jail, rel string) (any, error) {
	var missing []string
	var changes []Change
	var full string
	for part := range strings.SplitSeq(rel, "/") {
		full = path.Join(full, part)
		info, err := j.LstatDirect(full)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, full)
			changes = append(changes, Change{Target: Target{r, full}})
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("path component is not a directory")
		}
	}
	result := map[string]any{"path": rel, "created": len(missing) > 0}
	if len(missing) == 0 {
		return result, nil
	}
	return e.journalEffect(ctx, c, changes, func() (any, error) {
		return result, makeParents(ctx, j, missing)
	})
}

func makeParents(ctx context.Context, j *Jail, missing []string) error {
	for _, dst := range missing {
		if err := ctx.Err(); err != nil {
			return err
		}
		parent, err := openParent(j, dst)
		if err != nil {
			return err
		}
		name := path.Base(dst)
		err = parent.Mkdir(name, shareDirMode)
		if err == nil {
			err = syncDir(parent)
		}
		parent.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) move(ctx context.Context, c Caller, r Route, j *Jail, a pathsArgs) (any, error) {
	sourceRoute := r
	if r.Verb == "copy_file" {
		sourceRoute.Mode = Read
	}
	src, err := e.target(ctx, c, sourceRoute, a.Source)
	if err != nil {
		return nil, err
	}
	dst, err := e.target(ctx, c, r, a.Destination)
	if err != nil {
		return nil, err
	}
	if src == "." || src == dst || (r.Verb == "move_dir" && within(dst, src)) {
		return nil, errors.New("invalid source or destination")
	}
	if r.Verb == "copy_file" {
		rule := Route{r.Track, "read_binary", Read}
		if _, err := e.target(ctx, c, rule, a.Source); err != nil {
			return nil, err
		}
		img, err := snapshot(ctx, j, src)
		if err != nil {
			return nil, err
		}
		if img.info == nil {
			return nil, os.ErrNotExist
		}
		return e.put(ctx, c, r, j, dst, fileArgs{}, false, bytesCloneEmpty(img.data))
	}
	info, err := j.LstatDirect(src)
	if err != nil {
		return nil, err
	}
	if (r.Verb == "move_dir" && !info.IsDir()) || (r.Verb == "move_file" && !info.Mode().IsRegular()) {
		return nil, errors.New("unexpected source type")
	}
	if err := absent(j, dst); err != nil {
		return nil, err
	}
	changes := []Change{{Target: Target{r, src}, Trash: dst}, {Target: Target{r, dst}}}
	return e.effect(ctx, c, changes, func() (any, error) {
		return map[string]any{"source": src, "destination": dst}, moveConfined(ctx, j, src, dst, info)
	})
}

func bytesCloneEmpty(data []byte) []byte { return append([]byte{}, data...) }

func absent(j *Jail, rel string) error {
	if _, err := j.LstatDirect(rel); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return os.ErrExist
		}
		return err
	}
	return nil
}

func moveConfined(ctx context.Context, j *Jail, src, dst string, expected os.FileInfo) error {
	return moveWith(ctx, j, src, dst, expected, func(err error) error { return err })
}

// moveToTrash is moveConfined for a delete: a failure before or at the rename
// left the source in place (NotApplied); a failed directory sync after it is
// uncertain.
func moveToTrash(ctx context.Context, j *Jail, src, dst string, expected os.FileInfo) error {
	return moveWith(ctx, j, src, dst, expected, NotApplied)
}

// moveWith runs the confined rename; pre wraps every failure up to and
// including the rename itself.
func moveWith(ctx context.Context, j *Jail, src, dst string, expected os.FileInfo, pre func(error) error) error {
	from, err := openParent(j, src)
	if err != nil {
		return pre(err)
	}
	defer from.Close()
	to, err := openParent(j, dst)
	if err != nil {
		return pre(err)
	}
	defer to.Close()
	before, err := from.Lstat(path.Base(src))
	if err != nil || !os.SameFile(expected, before) {
		return pre(ErrCAS)
	}
	if err := checkParent(j, src, from); err != nil {
		return pre(err)
	}
	if err := checkParent(j, dst, to); err != nil {
		return pre(err)
	}
	if err := ctx.Err(); err != nil {
		return pre(err)
	}
	if err := renameExclusive(from, to, path.Base(src), path.Base(dst)); err != nil {
		return pre(err)
	}
	return errors.Join(syncDir(from), syncDir(to))
}

func (e *Engine) remove(ctx context.Context, c Caller, r Route, j *Jail, raw json.RawMessage) (any, error) {
	var a struct {
		Path     string   `json:"path"`
		Paths    []string `json:"paths"`
		Expected *string  `json:"expected_sha256"`
	}
	if r.Verb == "delete_files" {
		if err := Decode(raw, &a, []string{"paths"}); err != nil {
			return nil, err
		}
	} else {
		if err := decodeCAS(raw, &a, []string{"path"}); err != nil {
			return nil, err
		}
		a.Paths = []string{a.Path}
	}
	if len(a.Paths) == 0 || len(a.Paths) > 100 {
		return nil, ErrRate
	}
	changes := make([]Change, 0, len(a.Paths))
	infos := make([]os.FileInfo, 0, len(a.Paths))
	seen := map[string]bool{}
	for _, raw := range a.Paths {
		rel, err := e.target(ctx, c, r, raw)
		if err != nil {
			return nil, err
		}
		if seen[rel] {
			return nil, errors.New("duplicate or protected delete target")
		}
		seen[rel] = true
		var img image
		if r.Verb == "delete_dir" {
			img.info, err = j.LstatDirect(rel)
			if err == nil && !img.info.IsDir() {
				err = errors.New("not a directory")
			}
		} else {
			img, err = snapshot(ctx, j, rel)
		}
		if err != nil {
			return nil, err
		}
		if img.info == nil {
			return nil, os.ErrNotExist
		}
		change := Change{Target: Target{r, rel}, Trash: path.Join(".connector-trash", identifier())}
		if !img.info.IsDir() {
			change.Before = img.digest()
		}
		if a.Expected != nil && *a.Expected != change.Before {
			return nil, ErrCAS
		}
		changes = append(changes, change)
		infos = append(infos, img.info)
	}
	if err := e.reserveDeletes(ctx, c, changes); err != nil {
		return nil, err
	}
	return e.effect(ctx, c, changes, func() (any, error) {
		// Everything before the first move leaves every target unchanged, so a
		// refusal here is NotApplied (CALL_REFUSED), not an unknown outcome.
		// After an earlier file moved, the batch is partial and stays unknown.
		refuse := func(i int, err error) error {
			if i > 0 {
				return err
			}
			return NotApplied(err)
		}
		if err := makeTrash(j); err != nil {
			return nil, NotApplied(fmt.Errorf("%w: %w", ErrTrash, err))
		}
		trash, err := j.LstatDirect(".connector-trash")
		if err != nil || !trustedTrash(trash) {
			return nil, NotApplied(ErrTrash)
		}
		out := make([]map[string]any, 0, len(changes))
		for i, change := range changes {
			if change.Before != "" {
				current, err := snapshot(ctx, j, change.Path)
				if err != nil || current.digest() != change.Before || !os.SameFile(infos[i], current.info) {
					return nil, refuse(i, ErrCAS)
				}
			}
			if err := moveToTrash(ctx, j, change.Path, change.Trash, infos[i]); err != nil {
				if IsNotApplied(err) {
					return nil, refuse(i, errors.Unwrap(err))
				}
				return nil, err
			}
			out = append(out, map[string]any{"path": change.Path, "trash_path": change.Trash, "deleted_sha256": change.Before})
		}
		if r.Verb != "delete_files" {
			return out[0], nil
		}
		return map[string]any{"files": out, "deleted": len(out), "failed": 0}, nil
	})
}
