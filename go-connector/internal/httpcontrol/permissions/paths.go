package permissions

import (
	"regexp"
	"strings"
	"unicode"
)

var trackName = regexp.MustCompile("^[a-z][a-z0-9_]{0,31}$")

func ValidTrackName(name string) bool { return name != "fs" && trackName.MatchString(name) }

// ValidScopePath accepts canonical relative paths. An exclusion starts with
// a share name, while workspace_prefix is relative to Workspace.
func ValidScopePath(value string, qualified bool) bool {
	if qualified {
		track, rel, _ := strings.Cut(value, "/")
		if !ValidTrackName(track) {
			return false
		}
		value = rel
	}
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

func printable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) && r != ' ' {
			return false
		}
	}
	return true
}
