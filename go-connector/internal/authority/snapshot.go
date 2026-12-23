package authority

import (
	"os"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/seatpolicy"
)

// Store publishes immutable policies. Recheck the file generation at every
// admission and result check, including after an upstream round trip.
type Store struct {
	Filename string
	// A nonzero floor selects the saved, versioned production format.
	MinEpoch uint64
	active   atomic.Pointer[epoch]
}
type epoch struct {
	file   os.FileInfo
	policy *Policy
}

func sameGeneration(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime() == b.ModTime() && a.Mode() == b.Mode()
}

func (s *Store) Current() (*Policy, error) {
	for {
		old := s.active.Load()
		info, err := os.Lstat(s.Filename)
		if err != nil || !info.Mode().IsRegular() {
			return nil, ErrPolicy
		}
		if old != nil && sameGeneration(old.file, info) {
			return old.policy.current()
		}
		var p *Policy
		if s.MinEpoch != 0 {
			p, err = loadSnapshot(s.Filename, s.MinEpoch)
			if err == nil && old != nil && (p.epoch < old.policy.epoch || p.epoch == old.policy.epoch && p.digest != old.policy.digest) {
				return nil, ErrPolicy
			}
		} else {
			p, err = Load(s.Filename)
		}
		if err != nil {
			return nil, err
		}
		after, err := os.Lstat(s.Filename)
		if err != nil || !sameGeneration(info, after) {
			return nil, ErrPolicy
		}
		if s.active.CompareAndSwap(old, &epoch{after, p}) {
			return p.current()
		}
	}
}

var roleName = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,63}$")
var utcTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$`)

func (r *Row) validateSeat(name string) bool {
	profile, ok := seatpolicy.Binding(name, r.PolicyProfile, r.SeatTier)
	if !ok {
		return false
	}
	r.PolicyProfile = profile
	if r.LogicalRole != "" && !roleName.MatchString(r.LogicalRole) {
		return false
	}
	switch r.SeatTier {
	case "", "permanent":
		return r.ExpiresAt == ""
	case "promo":
		if !utcTime.MatchString(r.ExpiresAt) {
			return false
		}
		var err error
		r.cutoff, err = time.Parse(time.RFC3339Nano, r.ExpiresAt)
		return err == nil
	}
	return false
}

func (r Row) expired() bool { return r.SeatTier == "promo" && !time.Now().Before(r.cutoff) }
