// Package local reads the credentials that the configuration refers to.
package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
)

const maxSecretBytes = 128 << 10

var (
	envName       = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*$`)
	errInvalidRef = errors.New("a credential reference must be env:NAME or file:/absolute/path")
)

type Source struct{}

func (Source) ValidRef(ref string) bool {
	kind, target, _ := strings.Cut(ref, ":")
	switch kind {
	case "env":
		return envName.MatchString(target)
	case "file":
		return filepath.IsAbs(target) && filepath.Clean(target) == target && !strings.ContainsFunc(target, unicode.IsControl)
	default:
		return false
	}
}

func (s Source) Read(ctx context.Context, ref string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !s.ValidRef(ref) {
		return "", errInvalidRef
	}
	kind, target, _ := strings.Cut(ref, ":")
	if kind == "env" {
		if os.Getenv(target) == "" {
			return "", fmt.Errorf("environment variable %s is not set", target)
		}
		return credentialValue(ref, os.Getenv(target))
	}

	// Nonblocking open prevents a substituted pipe from hanging the resolver.
	file, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return "", fmt.Errorf("%s is a symbolic link; name the file itself", target)
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", target)
	}
	if mode := info.Mode().Perm(); mode != 0o600 && mode != 0o400 {
		return "", fmt.Errorf("%s has mode %04o; run chmod 600 on it", target, mode)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecretBytes+1))
	if err != nil {
		return "", err
	}
	return credentialValue(ref, string(data))
}

func credentialValue(ref, raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" || len(raw) > maxSecretBytes {
		return "", fmt.Errorf("%s is empty or larger than 128 KiB", ref)
	}
	// A value that is itself a reference was never resolved.
	scheme, target, found := strings.Cut(value, ":")
	if found && (scheme == "env" || scheme == "file" || scheme == "op" && strings.HasPrefix(target, "//")) {
		return "", fmt.Errorf("%s holds another reference, not a credential", ref)
	}
	return value, nil
}
