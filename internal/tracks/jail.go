package tracks

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// jail confines every open to one folder. A path is walked one component at a
// time, and a symbolic link in it is refused.
type jail struct {
	*os.Root
	base string
}

func openJail(configured string) (*jail, error) {
	base, err := filepath.EvalSymlinks(configured)
	if err != nil {
		return nil, Problem("The folder is not available on this computer.")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, Problem("The folder cannot be opened.")
	}
	return &jail{root, base}, nil
}

// resolve follows links and reports where a path really leads. It is used only
// to decide whether a listing may show a link.
func (j *jail) resolve(relative string) (string, error) {
	absolute, err := filepath.EvalSymlinks(filepath.Join(j.base, relative))
	if err != nil {
		return "", err
	}
	target, err := filepath.Rel(j.base, absolute)
	if err != nil || !filepath.IsLocal(target) {
		return "", errEscape
	}
	return target, nil
}

// parent opens the directory that holds relative. The caller closes it.
func (j *jail) parent(relative string) (*os.Root, string, error) {
	if !filepath.IsLocal(relative) {
		return nil, "", errEscape
	}
	dir, err := j.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	parts := strings.Split(relative, "/")
	for i, part := range parts[:len(parts)-1] {
		next, err := openDirectory(dir, part)
		dir.Close()
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", missingParent(path.Join(parts[:i+1]...))
		}
		if err != nil {
			return nil, "", err
		}
		dir = next
	}
	return dir, parts[len(parts)-1], nil
}

// missingParent is ErrParentMissing and also os.ErrNotExist.
func missingParent(name string) error {
	return errors.Join(ErrParentMissing, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist})
}

func openDirectory(dir *os.Root, name string) (*os.Root, error) {
	before, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlink
	}
	if !before.IsDir() {
		return nil, errNotDirectory
	}
	next, err := dir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := next.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		next.Close()
		return nil, errRaced
	}
	return next, nil
}

// lstat refuses a path that is a link.
func (j *jail) lstat(relative string) (os.FileInfo, error) {
	dir, name, err := j.parent(relative)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Lstat(name)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlink
	}
	return info, err
}

func (j *jail) open(relative string, directory bool) (*os.File, error) {
	dir, name, err := j.parent(relative)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	before, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlink
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if directory {
		if !before.IsDir() {
			return nil, errNotDirectory
		}
		flags |= syscall.O_DIRECTORY
	} else if !before.Mode().IsRegular() {
		return nil, errNotFile
	}
	file, err := dir.OpenFile(name, flags, 0)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !j.stillAt(file, relative) {
		file.Close()
		return nil, errRaced
	}
	return file, nil
}

// stillAt confirms the open file is at the path that was authorized. Only Linux
// reports the path of a descriptor.
func (j *jail) stillAt(file *os.File, relative string) bool {
	if runtime.GOOS != "linux" {
		return true
	}
	actual, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10))
	return err == nil && actual == filepath.Join(j.base, relative)
}

// sameParent reports whether opened is still the directory that holds relative.
func (j *jail) sameParent(relative string, opened *os.Root) bool {
	current, err := j.lstat(path.Dir(relative))
	if err != nil {
		return false
	}
	previous, err := opened.Stat(".")
	return err == nil && os.SameFile(current, previous)
}
