package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

var ErrBusy = errors.New("another process is using this receipt store")
var ErrUnavailable = errors.New("local receipt store unavailable")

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
	pending Outcome = "PENDING"
	Refused Outcome = "REFUSED"
)

// Each action has at most two records. validReceipt limits the size of
// their fields, so reserving this many also bounds the append log.
const (
	localReceiptLimit = 10000
	localLogLimit     = 64 << 20
)

// Local keeps a single append-only receipt log under an exclusive process lock.
// If an effect reserved a receipt without finishing it, reopening the log
// preserves the reservation and reports its outcome as unknown.
type Local struct {
	mu       sync.Mutex
	file     *os.File
	receipts map[string]Receipt
	failed   bool
}

func OpenLocal(directory string) (*Local, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer root.Close()
	file, err := root.OpenFile("receipts.jsonl", os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrUnavailable
	}
	local := &Local{file: file, receipts: make(map[string]Receipt)}
	if err := local.load(root); err != nil {
		_ = file.Close()
		if errors.Is(err, ErrBusy) {
			return nil, ErrBusy
		}
		return nil, ErrUnavailable
	}
	return local, nil
}

func (s *Local) load(root *os.Root) error {
	if err := syscall.Flock(int(s.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrBusy
		}
		return ErrUnavailable
	}
	info, err := s.file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > localLogLimit ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return ErrUnavailable
	}
	folder, err := root.Open(".")
	if err != nil {
		return err
	}
	defer folder.Close()
	if err := folder.Sync(); err != nil {
		return err
	}
	// A partial last append is never silently accepted. No writes may follow
	// an uncertain record, including after a process restart.
	if info.Size() > 0 {
		var tail [1]byte
		if _, err := s.file.ReadAt(tail[:], info.Size()-1); err != nil || tail[0] != '\n' {
			return ErrUnavailable
		}
	}
	scanner := bufio.NewScanner(s.file)
	for scanner.Scan() {
		var event Receipt
		if json.Unmarshal(scanner.Bytes(), &event) != nil || !validReceipt(event) {
			return ErrUnavailable
		}
		previous, found := s.receipts[event.ID]
		if event.State == pending && (found || len(s.receipts) >= localReceiptLimit) || event.State != pending &&
			(!found || previous.State != pending || !sameIntent(previous, event)) {
			return ErrUnavailable
		}
		s.receipts[event.ID] = event
	}
	return scanner.Err()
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
		return false, ErrUnavailable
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

func (s *Local) Query(ctx context.Context, actor, id string) (Receipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx); err != nil {
		return Receipt{}, false, err
	}
	receipt, ok := s.receipts[id]
	if !ok || receipt.Actor != actor {
		return Receipt{}, false, nil
	}
	if receipt.State == pending {
		receipt.State = Unknown
	}
	return receipt, true, nil
}

func (s *Local) check(ctx context.Context) error {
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
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}
