package authority

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/httpcontrol/permissions"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/httpcontrol/transfers/nfc"
)

// An omitted scope preserves legacy access. Explicit null and empty prefixes
// must never decode as an omitted scope, including on an unversioned policy.
type folderPrefix string

func (v *folderPrefix) UnmarshalJSON(data []byte) error {
	var rel string
	if json.Unmarshal(data, &rel) != nil || !permissions.ValidScopePath(rel, false) {
		return ErrPolicy
	}
	*v = folderPrefix(rel)
	return nil
}

func (r Row) validScopes() bool {
	for _, exclude := range r.ExcludePaths {
		if !permissions.ValidScopePath(exclude, true) {
			return false
		}
	}
	return true
}

// PathAllowed narrows an existing grant. Subtree operations (directory moves,
// project manifests, etc.) must not include even a descendant exclusion.
func (p Principal) PathAllowed(track, relative string, subtree bool) bool {
	if len(p.Row.ExcludePaths) == 0 && (track != "workspace" || p.Row.WorkspacePrefix == "") {
		return true
	}
	if strings.HasPrefix(relative, "/") || strings.ContainsAny(relative, "\\\x00") {
		return false
	}
	for seg := range strings.SplitSeq(relative, "/") {
		if seg == ".." {
			return false
		}
	}
	rel := path.Clean(relative)
	if track == "workspace" && p.Row.WorkspacePrefix != "" && !within(rel, string(p.Row.WorkspacePrefix)) {
		return false
	}
	target := nfc.Key(path.Join(track, rel))
	for _, excluded := range p.Row.ExcludePaths {
		blocked := nfc.Key(excluded)
		if within(target, blocked) || subtree && within(blocked, target) {
			return false
		}
	}
	return true
}
