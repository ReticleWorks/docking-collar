// Package seatpolicy provides the embedded tool profiles.
package seatpolicy

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

//go:embed tool_profiles.json
var raw []byte

type Policy struct {
	Prefixes, Personal map[string][]string
	NamedListing       []string `json:"named_listing"`
	RowProfiles        []string `json:"row_profiles"`
	Compatibility      map[string]map[string][]string
	Bindings, Tiers    map[string]string
	TierPrefixes       map[string]string `json:"tier_prefixes"`
}

var Default = func() (p Policy) {
	if json.Unmarshal(raw, &p) != nil || len(p.Personal) == 0 || len(p.Prefixes) == 0 {
		panic("invalid tool_profiles.json")
	}
	for _, profile := range p.Bindings {
		if _, ok := p.Personal[profile]; !ok {
			panic("invalid personal binding")
		}
	}
	return
}()

func RowProfile(profile string) bool { return slices.Contains(Default.RowProfiles, profile) }

func Standalone(profile string) bool {
	_, ok := Default.Personal[profile]
	return ok || RowProfile(profile)
}

// Binding preserves legacy ceilings and expiration requirements on saved rows.
func Binding(agent, profile, tier string) (string, bool) {
	if required, ok := Default.Bindings[agent]; ok {
		if profile != "" && profile != required {
			return "", false
		}
		profile = required
	}
	if required, ok := Default.Tiers[agent]; ok && tier != required {
		return "", false
	}
	for prefix, required := range Default.TierPrefixes {
		if strings.HasPrefix(agent, prefix) && tier != required {
			return "", false
		}
	}
	return profile, profile == "" || Standalone(profile)
}
