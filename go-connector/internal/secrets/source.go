package secrets

import (
	"context"
	"strings"
)

// Source resolves references supplied by trusted server configuration.
// A caller's tool arguments must never select a reference.
type Source interface {
	Read(context.Context, string) (string, error)
	ValidRef(string) bool
}

// ReferenceLike recognizes unresolved URL, environment and file references.
// Deployments can supply a narrower check to preserve their credential format.
func ReferenceLike(value string) bool {
	return strings.Contains(value, "://") || strings.HasPrefix(value, "env:") || strings.HasPrefix(value, "file:")
}
