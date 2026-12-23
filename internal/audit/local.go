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
	ErrBusy        = errors.New("another collar process is using this receipt store")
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
	// Denials live in their own rotating log, so a refused caller can never use
	// up the receipts that later writes need.
	denialLogLimit = 2 << 20
)

// Local keeps a single append-only receipt log under an exclusive process lock.
// If an effect reserved a receipt without finishing it, reopening the log
// preserves the reservation and reports its outcome as unknown.
type Local struct {
	mu       sync.Mutex
	root     *os.Root
	file     *os.File
	denials  *os.File
	receipts map[string]Receipt
	refused  map[string]Receipt
	failed   bool
	// inspect marks a view opened without the lock. It answers queries and
	// refuses every write.
	inspect bool
}

// OpenLocal takes the exclusive lock and returns ErrBusy while another process
// holds it.
func OpenLocal(directory string) (*Local, error) { return openLocal(directory, false) }

// InspectLocal reads the receipts without the lock, so a check can run beside a
// serving process.
func InspectLocal(directory string) (*Local, error) { return openLocal(directory, true) }

func openLocal(directory string, inspect bool) (*Local, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	local := &Local{root: root, receipts: map[string]Receipt{}, refused: map[string]Receipt{}, inspect: inspect}
	if err := local.open(); err != nil {
		_ = local.Close()
		if errors.Is(err, ErrBusy) {
			return nil, fmt.Errorf("%w (%s)", ErrBusy, directory)
		}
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
	} else {
		s.file, err = s.openLog(receiptLog, os.O_RDWR|os.O_CREATE|os.O_APPEND)
	}
	if err != nil {
		return err
	}
	if !s.inspect {
		if err := s.lock(); err != nil {
			return err
		}
	}
	if err := s.load(); err != nil {
		return err
	}
	for _, name := range []string{denialLogOld, denialLog} {
		s.loadDenials(name)
	}
	if !s.inspect {
		s.denials, err = s.openLog(denialLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	}
	return err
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

func (s *Local) lock() error {
	if err := syscall.Flock(int(s.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrBusy
		}
		return err
	}
	folder, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer folder.Close()
	return folder.Sync()
}

func (s *Local) load() error {
	raw, err := io.ReadAll(io.LimitReader(s.file, localLogLimit))
	if err != nil {
		return err
	}
	// A partial last append is never silently accepted. No writes may follow
	// an uncertain record, including after a process restart. A lock-free view
	// can meet the serving process in the middle of an append and skips it.
	complete := bytes.LastIndexByte(raw, '\n') + 1
	if complete != len(raw) && !s.inspect {
		return errors.New(receiptLog + " ends in a partial record")
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw[:complete]))
	for line := 1; scanner.Scan(); line++ {
		var event Receipt
		invalid := fmt.Errorf("%s line %d is not a valid receipt", receiptLog, line)
		if json.Unmarshal(scanner.Bytes(), &event) != nil || !validReceipt(event) {
			return invalid
		}
		previous, found := s.receipts[event.ID]
		if event.State == pending && (found || len(s.receipts) >= localReceiptLimit) || event.State != pending &&
			(!found || previous.State != pending || !sameIntent(previous, event)) {
			return invalid
		}
		s.receipts[event.ID] = event
	}
	return scanner.Err()
}

// loadDenials restores the denials that queries can still find. The log holds
// no pending effect, so an unreadable line is skipped.
func (s *Local) loadDenials(name string) {
	file, err := s.openLog(name, os.O_RDONLY)
	if err != nil {
		return
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event Receipt
		if json.Unmarshal(scanner.Bytes(), &event) == nil && validReceipt(event) && event.State == Refused {
			s.refused[event.ID] = event
		}
	}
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

func (s *Local) Reserve(ctx context.Context, receipt Receipt) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx); err != nil {
		return false, err
	}
	receipt.State, receipt.Time = pending, time.Now().UTC().Format(time.RFC3339Nano)
	if !validReceipt(receipt) {
		return false, ErrUnavailable
	}
	if prior, ok := s.receipts[receipt.ID]; ok {
		if !sameIntent(prior, receipt) {
			return false, ErrUnavailable
		}
		return false, nil
	}
	if len(s.receipts) >= localReceiptLimit {
		return false, ErrFull
	}
	if err := s.append(receipt); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Local) Finish(ctx context.Context, receipt Receipt, state Outcome) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx); err != nil {
		return err
	}
	prior, ok := s.receipts[receipt.ID]
	if !ok || !sameIntent(prior, receipt) || prior.State != pending || !terminal(state) {
		return ErrUnavailable
	}
	prior.State = state
	prior.Time = time.Now().UTC().Format(time.RFC3339Nano)
	return s.append(prior)
}

// Deny records a write that policy or arguments refused before any effect. The
// refusal stands whether or not the record can be saved.
func (s *Local) Deny(receipt Receipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt.State, receipt.Time = Refused, time.Now().UTC().Format(time.RFC3339Nano)
	if s.denials == nil || !validReceipt(receipt) {
		return ErrUnavailable
	}
	info, err := s.denials.Stat()
	if err != nil {
		return ErrUnavailable
	}
	if info.Size() >= denialLogLimit {
		if err := s.rotateDenials(); err != nil {
			return ErrUnavailable
		}
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return ErrUnavailable
	}
	if _, err := s.denials.Write(append(raw, '\n')); err != nil {
		return ErrUnavailable
	}
	s.refused[receipt.ID] = receipt
	return nil
}

// rotateDenials keeps the previous log and starts an empty one.
func (s *Local) rotateDenials() error {
	if err := s.root.Rename(denialLog, denialLogOld); err != nil {
		return err
	}
	_ = s.denials.Close()
	var err error
	s.denials, err = s.openLog(denialLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	clear(s.refused)
	s.loadDenials(denialLogOld)
	return err
}

func (s *Local) Query(ctx context.Context, actor, id string) (Receipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || ctx.Err() != nil {
		return Receipt{}, false, ErrUnavailable
	}
	receipt, ok := s.receipts[id]
	if !ok {
		receipt, ok = s.refused[id]
	}
	if !ok || receipt.Actor != actor {
		return Receipt{}, false, nil
	}
	if receipt.State == pending {
		receipt.State = Unknown
	}
	return receipt, true, nil
}

func (s *Local) check(ctx context.Context) error {
	if s.inspect {
		return ErrBusy
	}
	if s.file == nil || s.failed {
		return ErrUnavailable
	}
	return ctx.Err()
}

func (s *Local) append(receipt Receipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return ErrUnavailable
	}
	if _, err := s.file.Write(append(raw, '\n')); err != nil {
		s.failed = true
		return ErrUnavailable
	}
	if err := s.file.Sync(); err != nil {
		s.failed = true
		return ErrUnavailable
	}
	s.receipts[receipt.ID] = receipt
	return nil
}

func (s *Local) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	for _, file := range []*os.File{s.file, s.denials} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	s.file, s.denials = nil, nil
	return errors.Join(err, s.root.Close())
}
