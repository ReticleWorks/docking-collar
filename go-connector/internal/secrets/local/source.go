// Package local resolves the standalone server's configured secret references.
package local

import (
	"context"
	"errors"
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
	envName        = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*$`)
	errUnavailable = errors.New("configured credential unavailable")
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
	if ctx.Err() != nil || !s.ValidRef(ref) {
		return "", errUnavailable
	}
	kind, target, _ := strings.Cut(ref, ":")
	if kind == "env" {
		return credentialValue(os.Getenv(target))
	}

	// Nonblocking open prevents a substituted pipe from hanging the resolver.
	file, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSecretBytes {
		return "", errUnavailable
	}
	if mode := info.Mode().Perm(); mode != 0600 && mode != 0400 {
		return "", errUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecretBytes+1))
	if err != nil || ctx.Err() != nil {
		return "", errUnavailable
	}
	return credentialValue(string(data))
}

func credentialValue(raw string) (string, error) {
	if len(raw) > maxSecretBytes {
		return "", errUnavailable
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errUnavailable
	}
	// Refuse indirect references without rejecting URL values such as DSNs.
	scheme, target, found := strings.Cut(value, ":")
	if found && (scheme == "env" || scheme == "file" || scheme == "op" && strings.HasPrefix(target, "//")) {
		return "", errUnavailable
	}
	return value, nil
}
