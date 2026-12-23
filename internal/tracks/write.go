package tracks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/ReticleWorks/docking-collar/internal/nfc"
)

const (
	maxFile       = 64 << 20
	maxWriteFiles = 100
	newFileMode   = 0o600
	newFolderMode = 0o700
)

type fileArgs struct {
	Path     string  `json:"path"`
	Content  string  `json:"content"`
	Expected *string `json:"expected_sha256"`
}

// image is the state of a file before a write. A missing file has no info.
type image struct {
	data []byte
	info os.FileInfo
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (i image) matches(expected *string) bool {
	return expected == nil || i.info != nil && strings.EqualFold(*expected, digest(i.data))
}

func (i image) same(other image) bool {
	if i.info == nil || other.info == nil {
		return i.info == nil && other.info == nil
	}
	return os.SameFile(i.info, other.info) && i.info.ModTime().Equal(other.info.ModTime()) && bytes.Equal(i.data, other.data)
}

func (j *jail) snapshot(ctx context.Context, rel string) (image, error) {
	file, err := j.open(rel, false)
	if errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrParentMissing) {
		return image{}, nil
	}
	if err != nil {
		return image{}, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return image{}, err
	}
	body, err := readAll(ctx, io.LimitReader(file, maxFile+1))
	if err != nil {
		return image{}, err
	}
	if len(body) > maxFile {
		return image{}, errTooLarge
	}
	after, err := file.Stat()
	if err != nil || !before.ModTime().Equal(after.ModTime()) || int64(len(body)) != after.Size() {
		return image{}, errRaced
	}
	return image{body, before}, nil
}

func (op *operation) write(ctx context.Context, raw json.RawMessage) (any, error) {
	switch op.route.Verb {
	case "write_file", "append_file":
		var args fileArgs
		if err := decode(raw, &args, "path", "content"); err != nil {
			return nil, err
		}
		return op.put(ctx, args.Path, args.Expected, true, func(old image) ([]byte, error) {
			if op.route.Verb == "append_file" {
				return append(bytes.Clone(old.data), args.Content...), nil
			}
			return []byte(args.Content), nil
		})
	case "upload_file":
		var args struct {
			Path     string  `json:"path"`
			Base64   string  `json:"content_base64"`
			Expected *string `json:"expected_sha256"`
		}
		if err := decode(raw, &args, "path", "content_base64"); err != nil {
			return nil, err
		}
		data, err := base64.StdEncoding.Strict().DecodeString(args.Base64)
		if err != nil {
			return nil, fmt.Errorf("%w: content_base64 is not valid base64", ErrArguments)
		}
		return op.put(ctx, args.Path, args.Expected, true, func(image) ([]byte, error) { return data, nil })
	case "edit_file":
		return op.edit(ctx, raw)
	case "write_files":
		return op.putBatch(ctx, raw)
	case "make_dir":
		return op.makeDir(ctx, raw)
	case "copy_file":
		return op.copy(ctx, raw)
	default:
		return op.move(ctx, raw)
	}
}

// effect records the write before it starts and its outcome after. The write is
// refused, not unknown, when it fails before the first visible change.
func (op *operation) effect(ctx context.Context, run func(changed *bool) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := op.engine.cfg.Ledger.Prepare(ctx); err != nil {
		return err
	}
	changed := false
	err := run(&changed)
	after, cancel := context.WithTimeout(context.WithoutCancel(ctx), ioTimeout)
	defer cancel()
	if err != nil && !changed {
		if abandonErr := op.engine.cfg.Ledger.Abandon(after); abandonErr != nil {
			return errors.Join(ErrUnknown, err, abandonErr)
		}
		return err
	}
	if err = errors.Join(err, op.engine.cfg.Ledger.Finish(after, err == nil)); err != nil {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

// put replaces one file with the bytes that build returns for its old content.
func (op *operation) put(ctx context.Context, input string, expected *string, parents bool, build func(image) ([]byte, error)) (any, error) {
	rel, err := op.target(ctx, input)
	if err != nil {
		return nil, err
	}
	var missing []string
	old, err := op.jail.snapshot(ctx, rel)
	if parents && errors.Is(err, ErrParentMissing) {
		missing, err = op.jail.missingFolders(path.Dir(rel), map[string]bool{})
	}
	if err != nil {
		return nil, err
	}
	if !old.matches(expected) {
		return nil, ErrCAS
	}
	data, err := build(old)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, errTooLarge
	}
	return fileResult(rel, data), op.effect(ctx, func(changed *bool) error {
		if err := op.jail.makeFolders(ctx, missing, changed); err != nil {
			return err
		}
		return op.jail.replace(ctx, rel, old, data, changed)
	})
}

func fileResult(rel string, data []byte) map[string]any {
	return map[string]any{"path": rel, "bytes_written": len(data), "sha256": digest(data)}
}

func (op *operation) edit(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Path     string  `json:"path"`
		Expected *string `json:"expected_sha256"`
		DryRun   bool    `json:"dryRun"`
		Edits    []struct {
			Old string  `json:"oldText"`
			New *string `json:"newText"`
		} `json:"edits"`
	}
	if err := decode(raw, &args, "path", "edits"); err != nil {
		return nil, err
	}
	if len(args.Edits) == 0 {
		return nil, fmt.Errorf("%w: edits is empty", ErrArguments)
	}
	build := func(old image) ([]byte, error) {
		if old.info == nil {
			return nil, ErrMissing
		}
		if !utf8.Valid(old.data) {
			return nil, Problem("The file is not UTF-8 text.")
		}
		data := old.data
		for i, change := range args.Edits {
			if change.Old == "" || change.New == nil {
				return nil, fmt.Errorf("%w: each edit needs oldText and newText", ErrArguments)
			}
			if count := bytes.Count(data, []byte(change.Old)); count != 1 {
				return nil, Problem(fmt.Sprintf("Edit %d: oldText must match exactly once, but it matches %d times.", i+1, count))
			}
			data = bytes.Replace(data, []byte(change.Old), []byte(*change.New), 1)
			if len(data) > maxFile {
				return nil, errTooLarge
			}
		}
		return data, nil
	}
	if !args.DryRun {
		return op.put(ctx, args.Path, args.Expected, false, build)
	}
	rel, err := op.target(ctx, args.Path)
	if err != nil {
		return nil, err
	}
	old, err := op.jail.snapshot(ctx, rel)
	if err != nil {
		return nil, err
	}
	if !old.matches(args.Expected) {
		return nil, ErrCAS
	}
	data, err := build(old)
	if err != nil {
		return nil, err
	}
	result := fileResult(rel, data)
	result["bytes_written"], result["dryRun"] = 0, true
	return result, nil
}

func (op *operation) putBatch(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Files []json.RawMessage `json:"files"`
	}
	if err := decode(raw, &args, "files"); err != nil {
		return nil, err
	}
	if len(args.Files) == 0 || len(args.Files) > maxWriteFiles {
		return nil, fmt.Errorf("%w: files needs 1 to %d entries", ErrArguments, maxWriteFiles)
	}
	type item struct {
		path string
		data []byte
		old  image
	}
	items := make([]item, 0, len(args.Files))
	seen, planned := map[string]bool{}, map[string]bool{}
	var missing []string
	total := 0
	for _, row := range args.Files {
		var file fileArgs
		if err := decode(row, &file, "path", "content"); err != nil {
			return nil, err
		}
		rel, err := op.target(ctx, file.Path)
		if err != nil {
			return nil, err
		}
		if key := nfc.Key(rel); seen[key] {
			return nil, fmt.Errorf("%w: two files have the same path", ErrArguments)
		} else {
			seen[key] = true
		}
		old, err := op.jail.snapshot(ctx, rel)
		if errors.Is(err, ErrParentMissing) {
			var folders []string
			folders, err = op.jail.missingFolders(path.Dir(rel), planned)
			missing = append(missing, folders...)
		}
		if err != nil {
			return nil, err
		}
		if !old.matches(file.Expected) {
			return nil, ErrCAS
		}
		if total += len(old.data) + len(file.Content); total > maxFile {
			return nil, Problem("The batch exceeds the 64 MiB limit for writes.")
		}
		items = append(items, item{rel, []byte(file.Content), old})
	}
	results := make([]any, 0, len(items))
	for _, item := range items {
		results = append(results, fileResult(item.path, item.data))
	}
	return map[string]any{"files": results, "written": len(results)}, op.effect(ctx, func(changed *bool) error {
		if err := op.jail.makeFolders(ctx, missing, changed); err != nil {
			return err
		}
		for _, item := range items {
			if err := op.jail.replace(ctx, item.path, item.old, item.data, changed); err != nil {
				return err
			}
		}
		return nil
	})
}

func (op *operation) makeDir(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Path string `json:"path"`
	}
	if err := decode(raw, &args, "path"); err != nil {
		return nil, err
	}
	rel, err := op.target(ctx, args.Path)
	if err != nil {
		return nil, err
	}
	missing, err := op.jail.missingFolders(rel, map[string]bool{})
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": rel, "created": len(missing) > 0}, op.effect(ctx, func(changed *bool) error {
		return op.jail.makeFolders(ctx, missing, changed)
	})
}

func (op *operation) copy(ctx context.Context, raw json.RawMessage) (any, error) {
	source, destination, err := movePaths(raw)
	if err != nil {
		return nil, err
	}
	reader := *op
	reader.route.Write = false
	from, _, err := reader.existing(ctx, source)
	if err != nil {
		return nil, err
	}
	original, err := op.jail.snapshot(ctx, from)
	if err != nil {
		return nil, err
	}
	return op.put(ctx, destination, nil, false, func(old image) ([]byte, error) {
		if original.info == nil {
			return nil, ErrMissing
		}
		if old.info != nil {
			return nil, ErrExists
		}
		return original.data, nil
	})
}

func movePaths(raw json.RawMessage) (string, string, error) {
	var args struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	}
	err := decode(raw, &args, "source", "destination")
	return args.Source, args.Destination, err
}

func (op *operation) move(ctx context.Context, raw json.RawMessage) (any, error) {
	source, destination, err := movePaths(raw)
	if err != nil {
		return nil, err
	}
	src, err := op.target(ctx, source)
	if err != nil {
		return nil, err
	}
	dst, err := op.target(ctx, destination)
	if err != nil {
		return nil, err
	}
	info, err := op.jail.lstat(src)
	if err != nil {
		return nil, err
	}
	if op.route.Verb == "move_dir" && !info.IsDir() {
		return nil, errNotDirectory
	}
	if op.route.Verb == "move_file" && !info.Mode().IsRegular() {
		return nil, errNotFile
	}
	if within(dst, src) {
		return nil, Problem("The destination may not be the source or inside it.")
	}
	if _, err := op.jail.lstat(dst); err == nil {
		return nil, ErrExists
	} else if errors.Is(err, ErrParentMissing) || !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return map[string]any{"source": src, "destination": dst}, op.effect(ctx, func(changed *bool) error {
		return op.jail.rename(ctx, src, dst, info, changed)
	})
}

// replace swaps in the new content through a staged copy, so a reader sees the
// old file or the new one.
func (j *jail) replace(ctx context.Context, rel string, old image, data []byte, changed *bool) error {
	parent, name, err := j.parent(rel)
	if err != nil {
		return err
	}
	defer parent.Close()
	stage := stagePrefix + rand.Text()
	file, err := parent.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, newFileMode)
	if err != nil {
		return err
	}
	defer parent.Remove(stage)
	_, err = file.Write(data)
	if err == nil && old.info != nil {
		err = file.Chmod(old.info.Mode().Perm())
	}
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if actual, err := j.snapshot(ctx, rel); err != nil || !old.same(actual) {
		return ErrCAS
	}
	if !j.sameParent(rel, parent) {
		return errRaced
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if old.info != nil {
		err = parent.Rename(stage, name)
	} else if err = parent.Link(stage, name); errors.Is(err, errors.ErrUnsupported) || errors.Is(err, os.ErrPermission) {
		// Some file systems have no hard links.
		err = renameExclusive(parent, parent, stage, name)
	}
	if err != nil {
		return err
	}
	*changed = true
	return syncFolder(parent)
}

func (j *jail) rename(ctx context.Context, src, dst string, expected os.FileInfo, changed *bool) error {
	from, oldName, err := j.parent(src)
	if err != nil {
		return err
	}
	defer from.Close()
	to, newName, err := j.parent(dst)
	if err != nil {
		return err
	}
	defer to.Close()
	if before, err := from.Lstat(oldName); err != nil || !os.SameFile(expected, before) ||
		!j.sameParent(src, from) || !j.sameParent(dst, to) {
		return errRaced
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameExclusive(from, to, oldName, newName); err != nil {
		return err
	}
	*changed = true
	return errors.Join(syncFolder(from), syncFolder(to))
}

// missingFolders lists the folders of dir, outermost first, that do not exist
// yet and are not already planned.
func (j *jail) missingFolders(dir string, planned map[string]bool) ([]string, error) {
	var missing []string
	full := ""
	for part := range strings.SplitSeq(dir, "/") {
		full = path.Join(full, part)
		if planned[full] {
			continue
		}
		info, err := j.lstat(full)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, full)
			planned[full] = true
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errNotDirectory
		}
	}
	return missing, nil
}

func (j *jail) makeFolders(ctx context.Context, folders []string, changed *bool) error {
	for _, folder := range folders {
		if err := ctx.Err(); err != nil {
			return err
		}
		parent, name, err := j.parent(folder)
		if err != nil {
			return err
		}
		if err = parent.Mkdir(name, newFolderMode); err == nil {
			*changed = true
			err = syncFolder(parent)
		}
		parent.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func syncFolder(folder *os.Root) error {
	dir, err := folder.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	return nil // a file system that cannot sync a folder keeps the change
}
