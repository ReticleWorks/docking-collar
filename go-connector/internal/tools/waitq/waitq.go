// Package waitq holds the two wait primitives every Connector family shares:
// a bounded long-poll loop and an in-process rendezvous queue. Families do not
// carry their own sleep loops or job maps.
package waitq

import (
	"context"
	"errors"
	"time"
)

// Until re-reads until read reports done, the timeout passes, or ctx ends.
// A signal on wake (a record stored for the caller) ends the sleep early;
// interval is the safety re-read for state no wake announces. The read runs
// at least once, so a zero timeout is one immediate read. It returns the
// reason the loop stopped: nil when done, ErrTimeout when time ran out.
func Until(ctx context.Context, timeout time.Duration, interval time.Duration, wake <-chan struct{}, read func(ctx context.Context) (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		done, err := read(ctx)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return ErrTimeout
		}
		if interval <= 0 || interval > remaining {
			interval = remaining
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-wake:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// ErrTimeout reports a wait that ended without a result.
var ErrTimeout = errors.New("waitq: wait elapsed")
