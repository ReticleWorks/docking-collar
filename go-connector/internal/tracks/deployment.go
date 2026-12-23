package tracks

import (
	"errors"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
)

func protected(principal authority.Principal, track, relative string) error {
	if !principal.PathAllowed(track, relative, false) ||
		slices.ContainsFunc(strings.Split(strings.ToLower(relative), "/"), PrivateEntry) {
		return errors.New("path outside row scope")
	}
	return nil
}

func checkScope(principal authority.Principal, track, _ string, relative string, _ bool) error {
	return protected(principal, track, relative)
}
