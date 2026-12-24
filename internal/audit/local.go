// Package audit keeps the local receipts of writes and of refused writes.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrBusy        = errors.New("another collar process holds the receipt store")
	ErrFull        = errors.New("the receipt store is full")
	ErrUnavailable = errors.New("local receipt store unavailable")
)

// Outcome is the state of one receipt.
type Outcome string

// Receipt contains effect metadata. The journal stores neither tool arguments
// nor preimages, and only the owning caller can query its receipt.
type Receipt struct {
	ID     string  `json:"action_id"`
	Actor  string  `json:"actor"`
	Tool   string  `json:"tool"`
	Digest string  `json:"intent_sha256"`
	State  Outcome `json:"state"`
	Time   string  `json:"time"`
}

const (
	pending  Outcome = "PENDING"
	Observed Outcome = "OBSERVED" // the effect completed
	Unknown  Outcome = "UNKNOWN"  // the effect may have happened
	Refused  Outcome = "REFUSED"  // nothing changed
)

// Each action has at most two records. validReceipt limits the size of
// their fields, so reserving this many also bounds the append log.
const (
	localReceiptLimit = 10000
	localLogLimit     = 64 << 20

	receiptLog   = "receipts.jsonl"
	denialLog    = "denials.jsonl"
	denialLogOld = "denials.old.jsonl"
	// Refused writes and downloads change nothing. They live in their own
	// rotating log, so they can never use up the receipts that writes need.
	denialLogLimit = 2 << 20

	// lockWait bounds the wait for another process, which holds the lock only
	// while it appends one record.
	lockWait = 5 * time.Second
)

// Local is an append-only receipt log that several processes can share. Each
// append holds a file lock and first reads what the others added. A reservation
// that was never finished stays in the log, and its outcome is unknown.
type Local struct {
	mu       sync.Mutex
	root     *os.Root
	file     *os.File
	read     int64 // the part of file that receipts holds
	receipts map[string]Receipt
	failed   bool
	// inspect marks a view that creates nothing and refuses every write.
	inspect bool
}

// OpenLocal opens the receipts to read and write, and creates a missing log.
func OpenLocal(directory string) (*Local, error) { return openLocal(directory, false) }

// InspectLocal opens the receipts to read only.
func InspectLocal(directory string) (*Local, error) { return openLocal(directory, true) }

func openLocal(directory string, inspect bool) (*Local, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	local := &Local{root: root, receipts: map[string]Receipt{}, inspect: inspect}
	if err := local.open(); err != nil {
		_ = local.Close()
		return nil, fmt.Errorf("%w: %s: %w", ErrUnavailable, directory, err)
	}
	return local, nil
}

func (s *Local) open() error {
	var err error
	if s.inspect {
		s.file, err = s.openLog(receiptLog, os.O_RDONLY)
		if errors.Is(err, os.ErrNotExist) {
			return nil // nothing has been written yet
		}
		if err == nil {
			_, err = s.refresh()
		}
		return err
	}
	if s.file, err = s.openLog(receiptLog, os.O_RDWR|os.O_CREATE|os.O_APPEND); err != nil {
		return err
	}
	folder, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer folder.Close()
	if err := folder.Sync(); err != nil {
		return err
	}
	return s.exclusive(context.Background(), func() error { return nil })
}

func (s *Local) openLog(name string, flags int) (*os.File, error) {
	file, err := s.root.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > localLogLimit ||
		info.Sys().(*syscall.Stat_t).Nlink != 1) {
		err = fmt.Errorf("%s must be a private regular file (mode 0600)", name)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// flock waits for the lock on file until ctx ends. Closing file releases it.
func flock(ctx context.Context, file *os.File) error {
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return ErrBusy
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// Lock makes the caller the only holder of name among all processes that share
// the store. Closing the result releases it.
func (s *Local) Lock(ctx context.Context, name string) (io.Closer, error) {
	file, err := s.openLog(name+".lock", os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err := flock(ctx, file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// exclusive runs change as the only writer among all processes, with every
// earlier receipt loaded. No write may follow a partial record.
func (s *Local) exclusive(ctx context.Context, change func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inspect || s.file == nil || s.failed {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	if err := flock(ctx, s.file); err != nil {
		return err
	}
	defer syscall.Flock(int(s.file.Fd()), syscall.LOCK_UN)
	complete, err := s.refresh()
	if err != nil {
		return err
	}
	if !complete {
		return errors.New(receiptLog + " ends in a partial record")
	}
	return change()
}

// refresh loads the records that were added since the last call. It reports
// false when the log ends in a partial record. A reader without the lock can
// meet one while another process appends.
func (s *Local) refresh() (complete bool, err error) {
	raw, err := io.ReadAll(io.NewSectionReader(s.file, s.read, localLogLimit-s.read))
	if err != nil {
		return false, err
	}
	for line := range bytes.Lines(raw) {
		if line[len(line)-1] != '\n' {
			return false, nil
		}
		var event Receipt
		valid := json.Unmarshal(line, &event) == nil && validReceipt(event)
		previous, found := s.receipts[event.ID]
		if event.State == pending {
			valid = valid && !found && len(s.receipts) < localReceiptLimit
		} else {
			valid = valid && found && previous.State == pending && sameIntent(previous, event)
		}
		if !valid {
			return false, fmt.Errorf("%s has an invalid receipt at byte %d", receiptLog, s.read)
		}
		s.receipts[event.ID] = event
		s.read += int64(len(line))
	}
	return true, nil
}

// recorded finds a receipt that Record saved. It looks in the current log first,
// so a rotation by another process cannot hide a record. The log holds no
// pending effect, so an unreadable line is skipped.
func (s *Local) recorded(id string) (Receipt, bool) {
	for _, name := range []string{denialLog, denialLogOld} {
		file, err := s.openLog(name, os.O_RDONLY)
		if err != nil {
			continue
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			var event Receipt
			if json.Unmarshal(scanner.Bytes(), &event) == nil && event.ID == id && validReceipt(event) && terminal(event.State) {
				return event, true
			}
		}
	}
	return Receipt{}, false
}

func validReceipt(r Receipt) bool {
	if len(r.ID) == 0 || len(r.ID) > 160 || len(r.Actor) == 0 || len(r.Actor) > 128 ||
		len(r.Tool) == 0 || len(r.Tool) > 128 || len(r.Digest) != 64 ||
		strings.ContainsFunc(r.Digest, func(c rune) bool { return (c < '0' || c > '9') && (c < 'a' || c > 'f') }) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, r.Time)
	return err == nil && (r.State == pending || terminal(r.State))
}

func terminal(state Outcome) bool { return state == Observed || state == Unknown || state == Refused }

func sameIntent(a, b Receipt) bool {
	return a.Actor == b.Actor && a.Tool == b.Tool && a.Digest == b.Digest
}

// Reserve saves a receipt before its effect starts. It reports false when the
// same call already has one.
func (s *Local) Reserve(ctx context.Context, receipt Receipt) (started bool, err error) {
	err = s.exclusive(ctx, func() error {
		receipt.State, receipt.Time = pending, time.Now().UTC().Format(time.RFC3339Nano)
		if !validReceipt(receipt) {
			return ErrUnavailable
		}
		if prior, ok := s.receipts[receipt.ID]; ok {
			if !sameIntent(prior, receipt) {
				return ErrUnavailable
			}
			return nil
		}
		if len(s.receipts) >= localReceiptLimit {
			return ErrFull
		}
		started = true
		return s.append(receipt)
	})
	return started && err == nil, err
}

func (s *Local) Finish(ctx context.Context, receipt Receipt, state Outcome) error {
	return s.exclusive(ctx, func() error {
		prior, ok := s.receipts[receipt.ID]
		if !ok || !sameIntent(prior, receipt) || prior.State != pending || !terminal(state) {
			return ErrUnavailable
		}
		prior.State = state
		prior.Time = time.Now().UTC().Format(time.RFC3339Nano)
		return s.append(prior)
	})
}

// Record saves the final receipt of a call that changed nothing: a refused write
// or a download. The outcome stands whether or not the record can be saved.
func (s *Local) Record(receipt Receipt, state Outcome) error {
	return s.exclusive(context.Background(), func() error {
		receipt.State, receipt.Time = state, time.Now().UTC().Format(time.RFC3339Nano)
		raw, err := json.Marshal(receipt)
		if err != nil || !validReceipt(receipt) || !terminal(state) {
			return ErrUnavailable
		}
		if info, err := s.root.Lstat(denialLog); err == nil && info.Size() >= denialLogLimit {
			if err := s.root.Rename(denialLog, denialLogOld); err != nil {
				return err
			}
		}
		file, err := s.openLog(denialLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
		if err != nil {
			return err
		}
		_, err = file.Write(append(raw, '\n'))
		return errors.Join(err, file.Close())
	})
}

func (s *Local) Query(ctx context.Context, actor, id string) (Receipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || ctx.Err() != nil {
		return Receipt{}, false, ErrUnavailable
	}
	if s.file != nil {
		if _, err := s.refresh(); err != nil {
			return Receipt{}, false, ErrUnavailable
		}
	}
	receipt, ok := s.receipts[id]
	if !ok {
		receipt, ok = s.recorded(id)
	}
	if !ok || receipt.Actor != actor {
		return Receipt{}, false, nil
	}
	if receipt.State == pending {
		receipt.State = Unknown
	}
	return receipt, true, nil
}

// append saves one record. The caller holds the lock.
func (s *Local) append(receipt Receipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return ErrUnavailable
	}
	raw = append(raw, '\n')
	if _, err := s.file.Write(raw); err != nil {
		s.failed = true
		return ErrUnavailable
	}
	if err := s.file.Sync(); err != nil {
		s.failed = true
		return ErrUnavailable
	}
	s.receipts[receipt.ID] = receipt
	s.read += int64(len(raw))
	return nil
}

func (s *Local) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.file != nil {
		err = s.file.Close()
	}
	s.file = nil
	return errors.Join(err, s.root.Close())
}
