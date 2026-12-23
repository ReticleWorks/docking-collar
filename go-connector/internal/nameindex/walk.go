package nameindex

import (
	"strings"
)

var (
	// These are the non-ASCII folds that can spell ASCII policy paths.
	pathFold = strings.NewReplacer("ß", "ss", "ſ", "s", "ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl",
		"ﬃ", "ffi", "ﬄ", "ffl", "ﬅ", "st", "ﬆ", "st")
)

// FoldPolicyPath handles case and the non-ASCII folds that can spell ASCII paths.
func FoldPolicyPath(relative string) string {
	return pathFold.Replace(strings.ToLower(relative))
}
