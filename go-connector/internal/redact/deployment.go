package redact

import (
	"context"
	"os"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/secrets"
)

func Load(ctx context.Context, source secrets.Source, refs, env []string) (*Registry, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if len(refs)+len(env) > 256 {
		return nil, ErrUnsafe
	}
	r := &Registry{shared: &serviceTokens{}}
	for _, ref := range refs {
		if source == nil || !source.ValidRef(ref) {
			return nil, ErrUnsafe
		}
		value, err := source.Read(ctx, ref)
		if err != nil || value == "" {
			return nil, ErrUnsafe
		}
		if r.RegisterServiceToken(value) != nil {
			return nil, ErrUnsafe
		}
	}
	for _, name := range env {
		value := os.Getenv(name)
		if value == "" {
			return nil, ErrUnsafe
		}
		if r.RegisterServiceToken(value) != nil {
			return nil, ErrUnsafe
		}
	}
	return r, nil
}
