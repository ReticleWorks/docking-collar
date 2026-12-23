package tracks

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

var (
	ErrEscape  = errors.New("path resolves outside the track root")
	ErrSymlink = errors.New("path may not traverse symlinks")
	ErrNotFile = errors.New("not a file")
)

type Jail struct {
	*os.Root
	base string
}

func OpenJail(configured string) (*Jail, error) {
	if !filepath.IsAbs(configured) {
		return nil, errors.New("track root unavailable")
	}
	base, err := filepath.EvalSymlinks(configured)
	if err != nil {
		return nil, errors.New("track root unavailable")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, errors.New("track root unavailable")
	}
	return &Jail{root, base}, nil
}

// Resolve checks the spelled and resolved path. Open uses the jail descriptor
// and verifies components separately to keep concurrent replacements jailed.
func (j *Jail) Resolve(relative string) (string, error) {
	if !filepath.IsLocal(relative) {
		return "", ErrEscape
	}
	absolute, err := filepath.EvalSymlinks(filepath.Join(j.base, relative))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// A dangling link can still point outside the jail. Walk to the
			// first missing component without following any links.
			if _, check := j.LstatDirect(relative); errors.Is(check, ErrSymlink) {
				return "", check
			}
		}
		return "", err
	}
	path, err := filepath.Rel(j.base, absolute)
	if err != nil || !filepath.IsLocal(path) {
		return "", ErrEscape
	}
	return path, nil
}

func (j *Jail) parent(relative string) (*os.Root, string, error) {
	if !filepath.IsLocal(relative) {
		return nil, "", ErrEscape
	}
	dir, err := j.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	parts := strings.Split(relative, string(filepath.Separator))
	for _, part := range parts[:len(parts)-1] {
		next, err := openDirectory(dir, part)
		dir.Close()
		if err != nil {
			return nil, "", err
		}
		dir = next
	}
	return dir, parts[len(parts)-1], nil
}

func openDirectory(dir *os.Root, name string) (*os.Root, error) {
	before, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !before.IsDir() {
		return nil, syscall.ENOTDIR
	}
	return openPinnedDirectory(dir, name, before, ErrSymlink)
}

func openPinnedDirectory(dir *os.Root, name string, before os.FileInfo, changed error) (*os.Root, error) {
	next, err := dir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := next.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		next.Close()
		return nil, changed
	}
	return next, nil
}

func (j *Jail) LstatDirect(relative string) (os.FileInfo, error) {
	dir, name, err := j.parent(relative)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Lstat(name)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	return info, err
}

func (j *Jail) OpenDirect(relative string, directory bool) (*os.File, error) {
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
		return nil, ErrSymlink
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if directory {
		if !before.IsDir() {
			return nil, errors.New("not a directory")
		}
		flags |= syscall.O_DIRECTORY
	} else if !before.Mode().IsRegular() {
		return nil, ErrNotFile
	}
	file, err := dir.OpenFile(name, flags, 0)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		file.Close()
		return nil, errors.New("file changed while opening; retry")
	}
	if err := j.checkOpenPath(file, relative); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func (j *Jail) checkOpenPath(file *os.File, relative string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	actual, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10))
	if err != nil || actual != filepath.Join(j.base, relative) {
		return errors.New("file changed while opening; retry")
	}
	return nil
}
