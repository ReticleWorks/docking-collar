// Package audit defines the durable reservation boundary for downstream effects.
package audit

import (
	"context"
	"errors"
)

var (
	ErrDeleteRate   = errors.New("delete rate limit exceeded")
	ErrDeleteReview = errors.New("delete batch review required")
)

type Outcome string

const (
	Observed Outcome = "OBSERVED"
	Unknown  Outcome = "UNKNOWN"
)

// Writer admits a send only for a newly persisted reservation. Existing and
// uncertain reservations never authorize another dispatch.
type Writer[Intent any] interface {
	Reserve(ctx context.Context, intent Intent, requestID, readback string) (bool, error)
	Finish(ctx context.Context, intent Intent, requestID string, outcome Outcome) error
}
