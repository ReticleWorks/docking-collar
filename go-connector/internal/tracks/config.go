// Package tracks serves jailed filesystem reads, mutations and receipts.
package tracks

import (
	"errors"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/httpcontrol/permissions"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/nameindex"
)

type TrackConfig struct {
	Name              string   `json:"name"`
	Root              string   `json:"root"`
	ReadOnly          bool     `json:"read_only,omitempty"`
	ProtectedPrefixes []string `json:"protected_prefixes,omitempty"`
}

func trackConfigurations(configs []TrackConfig) (map[string]TrackConfig, error) {
	byName := make(map[string]TrackConfig, len(configs))
	for _, cfg := range configs {
		if !permissions.ValidTrackName(cfg.Name) || !filepath.IsAbs(cfg.Root) {
			return nil, errors.New("invalid filesystem track configuration")
		}
		if _, exists := byName[cfg.Name]; exists {
			return nil, errors.New("duplicate filesystem track name")
		}
		cfg.ProtectedPrefixes = slices.Clone(cfg.ProtectedPrefixes)
		for i, prefix := range cfg.ProtectedPrefixes {
			if !filepath.IsLocal(prefix) || prefix == "." || prefix != path.Clean(prefix) ||
				strings.ContainsAny(prefix, "\\\x00") {
				return nil, errors.New("invalid protected path")
			}
			cfg.ProtectedPrefixes[i] = nameindex.FoldPolicyPath(prefix)
		}
		byName[cfg.Name] = cfg
	}
	return byName, nil
}

// ValidateAuditDirectory keeps durable receipts outside all caller-visible roots.
func ValidateAuditDirectory(directory string, configs []TrackConfig) error {
	audit, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return errors.New("filesystem audit directory unavailable")
	}
	for _, cfg := range configs {
		root, err := filepath.EvalSymlinks(cfg.Root)
		if err != nil {
			return errors.New("filesystem track root unavailable")
		}
		insideRoot, rootErr := filepath.Rel(root, audit)
		insideAudit, auditErr := filepath.Rel(audit, root)
		if rootErr != nil || auditErr != nil || filepath.IsLocal(insideRoot) || filepath.IsLocal(insideAudit) {
			return errors.New("filesystem audit directory must be outside track roots")
		}
	}
	return nil
}

func configuredTrackNames(configs map[string]TrackConfig) []string {
	return slices.Sorted(maps.Keys(configs))
}
