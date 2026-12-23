package dispatch

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// Route only admits fixed inventory names. Discovery names and write-set
// suffixes are deliberately collapsed before anything reaches the counters.
// Families lists the service families of the route table.
func Families() []string {
	seen := map[string]bool{}
	var out []string
	for _, family := range append(slices.Collect(maps.Values(families)), "services") {
		if !seen[family] {
			seen[family] = true
			out = append(out, family)
		}
	}
	return out
}

func Route(name string) (string, string) {

	if family := families[name]; family != "" {
		return name, family
	}
	switch name {
	case "health", "discovery", "events", "ping", "protocol", "http":
		return name, name
	case "session_bootstrap":
		return name, "connector"
	}
	switch {
	case name == "svc.*" || strings.HasPrefix(name, "svc_"):
		return "svc.*", "services"
	}
	return "unknown", "unknown"
}

type Event struct {
	Route, Alias, Engine, Outcome, Caller string
	Member                                bool
	AuthCalls                             uint64
	AuthDuration                          time.Duration
}
