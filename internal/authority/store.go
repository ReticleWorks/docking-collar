package authority

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
)

// Store serves the current policy. It compares the file on every admission and
// result check, so an atomic replacement takes effect on the next call.
type Store struct {
	filename string
	active   atomic.Pointer[generation]
}

type generation struct {
	file   os.FileInfo
	policy *Policy
}

func NewStore(filename string) *Store { return &Store{filename: filename} }

func sameGeneration(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime() == b.ModTime() && a.Mode() == b.Mode()
}

func (s *Store) Current() (*Policy, error) {
	for {
		old := s.active.Load()
		info, err := os.Lstat(s.filename)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
		}
		if old != nil && sameGeneration(old.file, info) {
			return old.policy, nil
		}
		policy, err := Load(s.filename)
		if err != nil {
			return nil, err
		}
		after, err := os.Lstat(s.filename)
		if err != nil || !sameGeneration(info, after) {
			return nil, fmt.Errorf("%w: %w", ErrPolicy, errors.New("the file changed while it was read"))
		}
		if s.active.CompareAndSwap(old, &generation{after, policy}) {
			return policy, nil
		}
	}
}
