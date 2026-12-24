package mailbox

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// Stream is the one JetStream stream the mailboxes use. It holds every subject
// under "collar.".
const (
	Stream        = "COLLAR"
	streamSubject = "collar.>"
	storeTimeout  = 5 * time.Second
	scanBatch     = 256
)

var (
	// ErrUnavailable means the store did not answer. After a write has started,
	// ErrUnknown is returned instead.
	ErrUnavailable = errors.New("the message store is unavailable")
	// ErrUnknown means a write may have been stored.
	ErrUnknown  = errors.New("the outcome of the message write is unknown")
	errNotFound = errors.New("message not found")
	errRace     = errors.New("another message was stored first")
)

type Config struct {
	URL, User, Password string
}

// Store is one connection to JetStream. It is safe for concurrent use.
type Store struct {
	nc *nats.Conn
	js jetstream.JetStream
}

// Connect returns at once. It keeps trying to reach the server in the
// background, so an agent can use its other tools meanwhile.
func Connect(cfg Config) (*Store, error) {
	options := []nats.Option{
		nats.Timeout(storeTimeout), nats.RetryOnFailedConnect(true), nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second), nats.IgnoreAuthErrorAbort(),
		nats.ReconnectBufSize(-1), // a write made while disconnected must not be sent later
	}
	if cfg.User != "" {
		options = append(options, nats.UserInfo(cfg.User, cfg.Password))
	}
	nc, err := nats.Connect(cfg.URL, options...)
	if err != nil {
		return nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	return &Store{nc, js}, nil
}

func (s *Store) Close() { s.nc.Close() }

func (s *Store) Connected() bool { return s.nc.IsConnected() }

// Provision creates the stream if it is missing. The settings of an existing
// stream belong to the operator.
func (s *Store) Provision(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	for !s.Connected() {
		select {
		case <-ctx.Done():
			return ErrUnavailable
		case <-time.After(20 * time.Millisecond):
		}
	}
	_, err := s.js.Stream(ctx, Stream)
	if !errors.Is(err, jetstream.ErrStreamNotFound) {
		return err
	}
	_, err = s.js.CreateStream(ctx, jetstream.StreamConfig{
		Name: Stream, Subjects: []string{streamSubject}, Storage: jetstream.FileStorage,
		AllowAtomicPublish: true, AllowMsgTTL: true,
	})
	if errors.Is(err, jetstream.ErrStreamNameAlreadyInUse) {
		return nil // someone else has just created it
	}
	return err
}

// stored is one record of the stream.
type stored struct {
	seq     uint64
	subject string
	data    []byte
	at      time.Time
}

// readError turns a client error into one that is safe to report.
func readError(err error) error {
	var api *jetstream.APIError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, jetstream.ErrMsgNotFound):
		return errNotFound
	case errors.Is(err, jetstream.ErrStreamNotFound):
		return fmt.Errorf("%w: stream %s does not exist", ErrUnavailable, Stream)
	case errors.As(err, &api):
		return fmt.Errorf("%w: JetStream error %d", ErrUnavailable, api.ErrorCode)
	}
	return ErrUnavailable
}

func (s *Store) stream(ctx context.Context) (jetstream.Stream, error) {
	if !s.Connected() {
		return nil, ErrUnavailable
	}
	stream, err := s.js.Stream(ctx, Stream)
	return stream, readError(err)
}

// bounds returns the first and last sequence of the stream.
func (s *Store) bounds(ctx context.Context) (first, last uint64, err error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	stream, err := s.stream(ctx)
	if err != nil {
		return 0, 0, err
	}
	state := stream.CachedInfo().State
	return state.FirstSeq, state.LastSeq, nil
}

func (s *Store) get(ctx context.Context, seq uint64) (stored, error) {
	return s.fetch(ctx, func(ctx context.Context, stream jetstream.Stream) (*jetstream.RawStreamMsg, error) {
		return stream.GetMsg(ctx, seq)
	})
}

// last returns the newest record on a subject, which can hold wildcards.
func (s *Store) last(ctx context.Context, subject string) (stored, error) {
	return s.fetch(ctx, func(ctx context.Context, stream jetstream.Stream) (*jetstream.RawStreamMsg, error) {
		return stream.GetLastMsgForSubject(ctx, subject)
	})
}

func (s *Store) fetch(ctx context.Context, read func(context.Context, jetstream.Stream) (*jetstream.RawStreamMsg, error)) (stored, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	stream, err := s.stream(ctx)
	if err != nil {
		return stored{}, err
	}
	m, err := read(ctx, stream)
	if err != nil {
		return stored{}, readError(err)
	}
	return stored{m.Sequence, m.Subject, m.Data, m.Time}, nil
}

type record struct {
	subject string
	value   any
	ttl     time.Duration
}

// commit stores every record or none, and only when the stream still ends at
// revision. It returns errRace when it does not.
func (s *Store) commit(ctx context.Context, revision uint64, records []record) error {
	if !s.Connected() {
		return ErrUnavailable
	}
	batch := rand.Text()
	for i, r := range records {
		data, err := json.Marshal(r.value)
		if err != nil {
			return err
		}
		msg := nats.NewMsg(r.subject)
		msg.Data = data
		if r.ttl > 0 {
			msg.Header.Set("Nats-TTL", strconv.FormatInt(int64(r.ttl/time.Second), 10))
		}
		if i == 0 {
			msg.Header.Set("Nats-Expected-Last-Sequence", strconv.FormatUint(revision, 10))
		}
		if len(records) > 1 {
			msg.Header.Set("Nats-Batch-Id", batch)
			msg.Header.Set("Nats-Batch-Sequence", strconv.Itoa(i+1))
		}
		final := i == len(records)-1
		if final && len(records) > 1 {
			msg.Header.Set("Nats-Batch-Commit", "1")
		}
		if err := s.request(ctx, msg, final); err != nil {
			return err
		}
	}
	return nil
}

// request sends one part. Only the final part can store anything.
func (s *Store) request(ctx context.Context, msg *nats.Msg, final bool) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	reply, err := s.nc.RequestMsgWithContext(ctx, msg)
	if err != nil {
		if final && !errors.Is(err, nats.ErrNoResponders) {
			return ErrUnknown
		}
		return ErrUnavailable
	}
	if !final && len(reply.Data) == 0 {
		return nil
	}
	var ack struct {
		Error *jetstream.APIError `json:"error"`
		Seq   uint64              `json:"seq"`
	}
	if json.Unmarshal(reply.Data, &ack) != nil || ack.Error == nil && ack.Seq == 0 {
		return ErrUnknown
	}
	if ack.Error == nil {
		return nil
	}
	switch ack.Error.ErrorCode {
	case jetstream.JSErrCodeStreamWrongLastSequence, jetstream.JSErrCodeStreamWrongLastSequenceConstant:
		return errRace // a replicated stream uses the second code
	}
	return fmt.Errorf("%w: JetStream error %d", ErrUnavailable, ack.Error.ErrorCode)
}

// scan visits the records on some subjects in order, from a sequence or a time,
// until visit returns false. Filters must not overlap.
func (s *Store) scan(ctx context.Context, filters []string, from uint64, since time.Time, visit func(stored) (bool, error)) error {
	if !s.Connected() {
		return ErrUnavailable
	}
	cfg := jetstream.ConsumerConfig{AckPolicy: jetstream.AckNonePolicy, FilterSubjects: filters, InactiveThreshold: 30 * time.Second}
	if !since.IsZero() {
		cfg.DeliverPolicy, cfg.OptStartTime = jetstream.DeliverByStartTimePolicy, &since
	} else if from > 1 {
		cfg.DeliverPolicy, cfg.OptStartSeq = jetstream.DeliverByStartSequencePolicy, from
	}
	create, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	consumer, err := s.js.CreateConsumer(create, Stream, cfg)
	if err != nil {
		return readError(err)
	}
	info := consumer.CachedInfo()
	defer s.drop(info.Name)
	for remaining := info.NumPending; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := consumer.Fetch(int(min(remaining, scanBatch)), jetstream.FetchMaxWait(storeTimeout))
		if err != nil {
			return readError(err)
		}
		received := uint64(0)
		for msg := range batch.Messages() {
			received++
			meta, err := msg.Metadata()
			if err != nil {
				return err
			}
			more, err := visit(stored{meta.Sequence.Stream, msg.Subject(), msg.Data(), meta.Timestamp})
			if err != nil || !more {
				return err
			}
		}
		if received == 0 {
			// Records can expire between the count and the read.
			if err := batch.Error(); err != nil && !errors.Is(err, nats.ErrTimeout) {
				return readError(err)
			}
			return nil
		}
		remaining -= min(received, remaining)
	}
	return nil
}

func (s *Store) drop(consumer string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		_ = s.js.DeleteConsumer(ctx, Stream, consumer) // it expires on its own when this fails
	}()
}

// watch signals when a record arrives on one of the subjects. It starts before
// it returns, so a record stored after that is not missed. The caller calls stop.
func (s *Store) watch(ctx context.Context, filters []string) (arrived <-chan struct{}, stop func(), err error) {
	if !s.Connected() {
		return nil, nil, ErrUnavailable
	}
	create, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	consumer, err := s.js.CreateConsumer(create, Stream, jetstream.ConsumerConfig{AckPolicy: jetstream.AckNonePolicy,
		DeliverPolicy: jetstream.DeliverNewPolicy, FilterSubjects: filters, InactiveThreshold: time.Minute})
	if err != nil {
		return nil, nil, readError(err)
	}
	signal := make(chan struct{}, 1)
	subscription, err := consumer.Consume(func(jetstream.Msg) {
		select {
		case signal <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return nil, nil, readError(err)
	}
	return signal, sync.OnceFunc(func() {
		subscription.Stop()
		s.drop(consumer.CachedInfo().Name)
	}), nil
}
