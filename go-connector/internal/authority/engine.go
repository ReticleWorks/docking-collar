package authority

import (
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/seatpolicy"
)

var shareActions = []string{"list", "read", "read_files", "read_binary", "search", "info", "write_file", "write_files", "append_file", "edit_file", "delete_file", "delete_files", "delete_dir", "move_file", "move_dir", "copy_file", "make_dir", "upload_file", "download_session", "upload_session", "upload_session_status", "upload_session_close"}
var trackActions = map[string][]string{
	"workspace": shareActions, "documents": shareActions, "datasets": shareActions,
}

func Permits(profile, op string) bool { return PermitsAgent(profile, op, "") }

// PermitsAgent is a ceiling. Every route must still check its row grant.
func PermitsAgent(profile, op, agent string) bool {
	if profile == "" || seatpolicy.RowProfile(profile) || op == "ping" {
		return true
	}
	switch op {
	case "connector_capabilities", "describe_tool", "call_tool", "connector_batch", "connector_job_status", "connector_action_receipts":
		return true
	}
	catalog := currentCatalog()
	if tools, personal := catalog.Personal[profile]; personal {
		if slices.Contains(seatpolicy.Default.Compatibility[profile][agent], op) {
			return true
		}
		return slices.Contains(tools, op) || slices.ContainsFunc(catalog.PersonalFamilies[profile], func(prefix string) bool { return strings.HasPrefix(op, prefix) })
	}
	for v := range strings.SplitSeq(profile, ",") {
		prefixes, ok := catalog.Prefixes[v]
		if !ok {
			return false
		}
		if strings.HasPrefix(op, "connector_") || strings.HasPrefix(op, "memory_") || op == "session_bootstrap" {
			return true
		}
		for _, prefix := range prefixes {
			if strings.HasPrefix(op, prefix) {
				return true
			}
		}
		if slices.Contains(prefixes, "fs_") {
			track, verb, _ := strings.Cut(op, "_")
			if slices.Contains(trackActions[track], verb) {
				return true
			}
		}
	}
	return false
}

// The existing composable profiles form a union. Personal profiles are
// standalone ceilings, so adding a second header cannot widen them.
func ParseProfile(values []string) (string, bool) {
	if len(values) == 0 {
		return "", true
	}
	if len(values) != 1 {
		return "", false
	}
	catalog := currentCatalog()
	parts := strings.Split(strings.ToLower(values[0]), ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
		if _, personal := catalog.Personal[parts[i]]; personal || seatpolicy.RowProfile(parts[i]) {
			if len(parts) != 1 {
				return "", false
			}
			continue
		}
		if _, ok := catalog.Prefixes[parts[i]]; !ok {
			return "", false
		}
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), ","), true
}
