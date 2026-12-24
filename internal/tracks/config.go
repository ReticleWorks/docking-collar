// Package tracks serves the configured folders. Every path is checked against
// the caller's grant and opened component by component, so neither a link nor a
// concurrent rename can leave the folder.
package tracks

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/nfc"
)

// TrackConfig is one configured folder.
type TrackConfig struct {
	Name              string   `json:"name"`
	Root              string   `json:"root"`
	ReadOnly          bool     `json:"read_only,omitempty"`
	ProtectedPrefixes []string `json:"protected_prefixes,omitempty"`
}

func validateTracks(configs []TrackConfig) (map[string]TrackConfig, error) {
	byName := make(map[string]TrackConfig, len(configs))
	for _, cfg := range configs {
		if !authority.ValidFolderName(cfg.Name) {
			return nil, fmt.Errorf("folder name %q must be 1 to 32 lowercase letters, digits or underscores, start with a letter, and not be fs", cfg.Name)
		}
		if _, exists := byName[cfg.Name]; exists {
			return nil, fmt.Errorf("two folders are named %q", cfg.Name)
		}
		if !filepath.IsAbs(cfg.Root) {
			return nil, fmt.Errorf("folder %q needs a root", cfg.Name)
		}
		cfg.ProtectedPrefixes = slices.Clone(cfg.ProtectedPrefixes)
		for i, prefix := range cfg.ProtectedPrefixes {
			if !filepath.IsLocal(prefix) || prefix == "." || prefix != path.Clean(prefix) || strings.ContainsAny(prefix, "\\\x00") {
				return nil, fmt.Errorf("folder %q: protected_prefixes entry %q must be a clean relative path", cfg.Name, prefix)
			}
			cfg.ProtectedPrefixes[i] = nfc.Key(prefix)
		}
		byName[cfg.Name] = cfg
	}
	// Each root has its own write lock, so a file may lie below only one of them.
	for _, a := range configs {
		for _, b := range configs {
			if a.Name == b.Name || a.ReadOnly || b.ReadOnly {
				continue
			}
			if held, err := inside(a.Root, b.Root); err != nil {
				return nil, fmt.Errorf("folder %q: %w", a.Name, err)
			} else if held {
				return nil, fmt.Errorf("the folders %q and %q overlap and agents can write to both; make one read_only, or keep one and use path_prefixes in the policy", a.Name, b.Name)
			}
		}
	}
	return byName, nil
}

// ValidateAuditDirectory keeps receipts outside every folder an agent can see.
func ValidateAuditDirectory(directory string, configs []TrackConfig) error {
	for _, cfg := range configs {
		inRoot, rootErr := inside(directory, cfg.Root)
		inAudit, auditErr := inside(cfg.Root, directory)
		if err := errors.Join(rootErr, auditErr); err != nil {
			return fmt.Errorf("folder %q or its audit_dir: %w", cfg.Name, err)
		}
		if inRoot || inAudit {
			return errors.New("audit_dir must be outside every folder, and no folder may be inside it")
		}
	}
	return nil
}

// Holding names the folder that contains a file, or returns "". The file need
// not exist: an agent could create a missing one.
func Holding(file string, configs []TrackConfig) (string, error) {
	if file == "" {
		return "", nil
	}
	for _, cfg := range configs {
		held, err := inside(filepath.Dir(file), cfg.Root)
		if err != nil {
			return "", fmt.Errorf("folder %q: %w", cfg.Name, err)
		}
		if held {
			return cfg.Name, nil
		}
	}
	return "", nil
}

// inside reports whether a directory is root or lies below it. It compares the
// directories themselves, because a disk that ignores case gives one directory
// several names.
func inside(directory, root string) (bool, error) {
	target, err := os.Stat(root)
	if err != nil {
		return false, err
	}
	resolved, err := filepath.EvalSymlinks(directory)
	for errors.Is(err, os.ErrNotExist) && directory != filepath.Dir(directory) {
		// An agent could create the target of a dangling link later.
		if _, err := os.Lstat(directory); err == nil {
			return false, fmt.Errorf("%s is a symbolic link to a path that does not exist", directory)
		}
		directory = filepath.Dir(directory)
		resolved, err = filepath.EvalSymlinks(directory)
	}
	if err != nil {
		return false, err
	}
	for {
		info, err := os.Stat(resolved)
		if err != nil || os.SameFile(info, target) {
			return err == nil, err
		}
		parent := filepath.Dir(resolved)
		if parent == resolved {
			return false, nil
		}
		resolved = parent
	}
}
