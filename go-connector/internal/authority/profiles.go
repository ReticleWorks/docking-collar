package authority

import (
	"slices"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/seatpolicy"
)

// ProfileCatalog is the X-Agent-Profile ceiling table. Prefixes holds the
// combinable profiles (a tool is visible when its name starts with one of the
// profile's prefixes); Personal holds the exclusive personal ceilings (exact
// tool names) and PersonalFamilies the tool-family prefixes a personal
// ceiling also admits. A ceiling is never a grant: every route still checks
// the caller's row.
//
// Profile names and tool prefixes come from seatpolicy/tool_profiles.json.
type ProfileCatalog struct {
	Prefixes         map[string][]string
	Personal         map[string][]string
	PersonalFamilies map[string][]string
}

var embeddedCatalog = DefaultProfileCatalog()

// DefaultProfileCatalog returns a copy of the compiled (embedded) catalog.
func DefaultProfileCatalog() *ProfileCatalog {
	return (&ProfileCatalog{Prefixes: seatpolicy.Default.Prefixes, Personal: seatpolicy.Default.Personal, PersonalFamilies: map[string][]string{}}).clone()
}

func currentCatalog() *ProfileCatalog {
	return embeddedCatalog
}

func (c *ProfileCatalog) clone() *ProfileCatalog {
	cp := func(in map[string][]string) map[string][]string {
		out := make(map[string][]string, len(in))
		for k, v := range in {
			out[k] = slices.Clone(v)
		}
		return out
	}
	return &ProfileCatalog{Prefixes: cp(c.Prefixes), Personal: cp(c.Personal), PersonalFamilies: cp(c.PersonalFamilies)}
}
