package authority

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/ReticleWorks/docking-collar/internal/nfc"
)

var folderName = regexp.MustCompile("^[a-z][a-z0-9_]{0,31}$")

// ValidFolderName reports whether name can be a configured folder. "fs" is the
// prefix of the tools that take a folder argument.
func ValidFolderName(name string) bool { return name != "fs" && folderName.MatchString(name) }

// validScopePath accepts a canonical relative path without wildcards.
func validScopePath(value string) bool {
	if !printable(value) || strings.ContainsAny(value, "\\*?[]") {
		return false
	}
	for part := range strings.SplitSeq(value, "/") {
		if part == "" || part == "." || part == ".." || strings.TrimSpace(part) != part {
			return false
		}
	}
	return true
}

// IsLoopback reports whether a host name or address is this machine.
func IsLoopback(host string) bool {
	address, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && address.IsLoopback()
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// folderPrefix confines an agent to one subtree of a folder. An empty or null
// prefix is an error, so it can never read as "no prefix".
type folderPrefix string

func (v *folderPrefix) UnmarshalJSON(data []byte) error {
	var rel string
	if json.Unmarshal(data, &rel) != nil || !validScopePath(rel) {
		return fmt.Errorf("path_prefixes value %s must be a relative path inside the folder", data)
	}
	*v = folderPrefix(rel)
	return nil
}

func within(target, base string) bool {
	return target == base || strings.HasPrefix(target, base+"/")
}

// PathAllowed narrows a folder grant to the agent's prefix and exclusions. A
// subtree operation, such as a directory move, must not contain an exclusion.
func (p Principal) PathAllowed(folder, relative string, subtree bool) bool {
	prefix := string(p.Row.PathPrefixes[folder])
	if len(p.Row.ExcludePaths) == 0 && prefix == "" {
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
	if prefix != "" && !within(rel, prefix) {
		return false
	}
	target := nfc.Key(path.Join(folder, rel))
	for _, excluded := range p.Row.ExcludePaths {
		blocked := nfc.Key(excluded)
		if within(target, blocked) || subtree && within(blocked, target) {
			return false
		}
	}
	return true
}
