package tracks

import (
	"context"
	"errors"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
)

var ErrRate = audit.ErrDeleteRate

type DeleteLedger interface {
	ReserveDeletes(context.Context, string, string, int, bool, func() time.Time) error
}

// DeleteBudget charges filesystem deletes to the serving journal.
type DeleteBudget struct {
	Journal DeleteLedger
	Now     func() time.Time
}

func (b *DeleteBudget) Reserve(ctx context.Context, c Caller) error {
	err := b.reserve(ctx, c, 1, false)
	if errors.Is(err, audit.ErrDeleteReview) {
		return ErrRate
	}
	return err
}

func (b *DeleteBudget) reserve(ctx context.Context, c Caller, count int, reviewed bool) error {
	if b == nil || b.Journal == nil {
		return errors.New("durable delete budget unavailable")
	}
	now := b.Now
	if now == nil {
		now = time.Now
	}
	return b.Journal.ReserveDeletes(ctx, c.Actor, c.ActionID, count, reviewed, now)
}

func (e *Engine) reserveDeletes(ctx context.Context, c Caller, changes []Change) error {
	err := e.cfg.DeleteBudget.reserve(ctx, c, len(changes), false)
	if !errors.Is(err, audit.ErrDeleteReview) {
		return err
	}
	if e.cfg.DeleteReview == nil || changes[0].Verb != "delete_files" {
		return ErrRate
	}
	// Review I/O runs outside the journal lock. Recheck the per-second limit
	// after the review since another delete may have been admitted meanwhile.
	if err := e.cfg.DeleteReview(ctx, c, changes); err != nil {
		return err
	}
	return e.cfg.DeleteBudget.reserve(ctx, c, len(changes), true)
}
