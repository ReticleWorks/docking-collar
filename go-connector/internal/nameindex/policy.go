package nameindex

import "strings"

// Protected keeps internal filesystem state out of search and file results.
func Protected(_ string, relative string, _ bool) bool {
	for part := range strings.SplitSeq(FoldPolicyPath(relative), "/") {
		if strings.HasPrefix(part, ".connector-trash") || strings.HasPrefix(part, ".connector-stage-") || strings.HasPrefix(part, ".connector-upload-") {
			return true
		}
	}
	return false
}
