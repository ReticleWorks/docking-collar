// Package tracks serves the configured folders. Every path is checked against
// the caller's grant and opened component by component, so neither a link nor a
// concurrent rename can leave the folder.
package tracks

import (
	"errors"
	"fmt"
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
	return byName, nil
}

// ValidateAuditDirectory keeps receipts outside every folder an agent can see.
func ValidateAuditDirectory(directory string, configs []TrackConfig) error {
	audit, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return fmt.Errorf("audit_dir: %w", err)
	}
	for _, cfg := range configs {
		root, err := filepath.EvalSymlinks(cfg.Root)
		if err != nil {
			return fmt.Errorf("folder %q: %w", cfg.Name, err)
		}
		insideRoot, rootErr := filepath.Rel(root, audit)
		insideAudit, auditErr := filepath.Rel(audit, root)
		if rootErr != nil || auditErr != nil || filepath.IsLocal(insideRoot) || filepath.IsLocal(insideAudit) {
			return errors.New("audit_dir must be outside every folder, and no folder may be inside it")
		}
	}
	return nil
}

// Holding names the folder that contains a file, or returns "".
func Holding(file string, configs []TrackConfig) string {
	directory, err := filepath.EvalSymlinks(filepath.Dir(file))
	if file == "" || err != nil {
		return "" // a missing file is reported when it is read
	}
	for _, cfg := range configs {
		root, err := filepath.EvalSymlinks(cfg.Root)
		if err != nil {
			continue
		}
		if inside, err := filepath.Rel(root, directory); err == nil && filepath.IsLocal(inside) {
			return cfg.Name
		}
	}
	return ""
}
