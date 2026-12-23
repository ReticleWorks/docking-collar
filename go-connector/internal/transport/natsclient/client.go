// Package natsclient is the Connector's in-process NATS JetStream transport.
// It replaces the Python nats-py pool and the stdio sequencing workers: the
// owner holds one authenticated connection, every call is bounded by a
// context, and the caller sees only sequence metadata and stored records.
//
// The package carries no message semantics. It exposes the primitives the
// message engine needs: bounded reads by sequence or subject, fenced single
// publishes, atomic batch commits, consumer scans that stop at a ceiling,
// wake notifications and durable-consumer filter/pause control.
package natsclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// DefaultTimeout bounds one JetStream round trip. Reads keep this budget; a
// reply commit passes its own longer context.
const DefaultTimeout = 2 * time.Second

// ErrWrongLastSequence is JetStream's err_code for a failed Nats-Expected-*
// fence: another write landed first and the caller must re-read and retry.
const ErrWrongLastSequence = 10071

var (
	// ErrNotFound reports an absent sequence or subject.
	ErrNotFound = errors.New("natsclient: not found")
	// ErrUnavailable reports a connection or timeout failure. The outcome of a
	// write that returns it is unknown.
	ErrUnavailable = errors.New("natsclient: store unavailable")
)

// APIError is a server refusal with its JetStream codes. A refusal is
// definite: nothing was stored.
type APIError struct {
	Code        int
	ErrCode     int
	Description string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("jetstream refused the request (code %d, err_code %d)", e.Code, e.ErrCode)
}

// IsWrongLastSequence reports a lost Nats-Expected-* race.
func IsWrongLastSequence(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.ErrCode == ErrWrongLastSequence
}

// Config selects the server. The password is resolved by the caller from
// deployment; this package never reads the environment.
type Config struct {
	URL      string
	User     string
	Password string
	Timeout  time.Duration
}

// Client is safe for concurrent use.
type Client struct {
	session atomic.Pointer[session]
	started <-chan struct{}
	stop    context.CancelFunc
	timeout time.Duration
	mu      sync.Mutex
	streams map[string]jetstream.Stream
}

type session struct {
	nc *nats.Conn
	js jetstream.JetStream
}

// Connect starts an authenticated connection. The client can be returned
// while NATS is still retrying the initial connection.
func Connect(cfg Config) (*Client, error) {
	c := newClient(cfg.Timeout)
	if err := c.connect(cfg, nil); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) connect(cfg Config, degraded func()) error {
	opts := []nats.Option{
		nats.Timeout(c.timeout), nats.RetryOnFailedConnect(true), nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second), nats.IgnoreAuthErrorAbort(),
		// A publish made during a disconnect must not be sent later.
		nats.ReconnectBufSize(-1),
	}
	if degraded != nil {
		opts = append(opts, nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				degraded()
			}
		}))
	}
	if cfg.User != "" {
		opts = append(opts, nats.UserInfo(cfg.User, cfg.Password))
	}
	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return ErrUnavailable
	}
	return c.attach(nc)
}

func newClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Client{timeout: timeout, streams: map[string]jetstream.Stream{}}
}

func (c *Client) attach(nc *nats.Conn) error {
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return ErrUnavailable
	}
	c.session.Store(&session{nc: nc, js: js})
	return nil
}

// Close drains nothing: pending requests fail with ErrUnavailable.
func (c *Client) Close() {
	if c.started != nil {
		c.stop()
		<-c.started
	}
	if s := c.session.Load(); s != nil {
		s.nc.Close()
	}
}

// Connected reports the current connection state without waiting for a dial.
func (c *Client) Connected() bool { return c.live() != nil }

func (c *Client) live() *session {
	s := c.session.Load()
	if s == nil || !s.nc.IsConnected() {
		return nil
	}
	return s
}

// Stored is one record as read from a stream. Header keys are lower-cased.
type Stored struct {
	Seq     uint64
	Subject string
	Data    []byte
	Header  map[string]string
	Time    time.Time
}

// State is the stream state used for revisions and watermarks.
type State struct {
	Created           time.Time
	First             uint64
	Last              uint64
	Messages          uint64
	MaxAge            time.Duration
	MaxMsgsPerSubject int64
}

type budgetKey struct{}

// WithBudget sets the per-round-trip budget for calls made with the returned
// context. A reply is one user-visible write, not a read page: it runs on a
// longer budget so a loaded store costs latency instead of the whole reply.
func WithBudget(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, budgetKey{}, d)
}

func (c *Client) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	d := c.timeout
	if b, ok := ctx.Value(budgetKey{}).(time.Duration); ok && b > 0 {
		d = b
	}
	return context.WithTimeout(ctx, d)
}

func (c *Client) stream(ctx context.Context, name string) (jetstream.Stream, error) {
	session := c.live()
	if session == nil {
		return nil, ErrUnavailable
	}
	c.mu.Lock()
	cached := c.streams[name]
	c.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	s, err := session.js.Stream(ctx, name)
	if err != nil {
		return nil, classify(err)
	}
	c.mu.Lock()
	c.streams[name] = s
	c.mu.Unlock()
	return s, nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var api *jetstream.APIError
	switch {
	case errors.Is(err, jetstream.ErrMsgNotFound), errors.Is(err, jetstream.ErrConsumerNotFound),
		errors.Is(err, jetstream.ErrStreamNotFound):
		return fmt.Errorf("%w", ErrNotFound)
	case errors.As(err, &api):
		if api.ErrorCode == jetstream.JSErrCodeMessageNotFound || api.ErrorCode == jetstream.JSErrCodeConsumerNotFound {
			return ErrNotFound
		}
		return &APIError{Code: api.Code, ErrCode: int(api.ErrorCode), Description: api.Description}
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, nats.ErrTimeout), errors.Is(err, nats.ErrNoResponders),
		errors.Is(err, nats.ErrConnectionClosed), errors.Is(err, nats.ErrDisconnected), errors.Is(err, nats.ErrReconnectBufExceeded):
		return ErrUnavailable
	}
	return err
}

// State reads the stream's revision fields.
func (c *Client) State(ctx context.Context, stream string) (State, error) {
	ctx, cancel := c.bound(ctx)
	defer cancel()
	s, err := c.stream(ctx, stream)
	if err != nil {
		return State{}, err
	}
	info, err := s.Info(ctx)
	if err != nil {
		return State{}, classify(err)
	}
	return State{Created: info.Created, First: info.State.FirstSeq, Last: info.State.LastSeq, Messages: info.State.Msgs,
		MaxAge: info.Config.MaxAge, MaxMsgsPerSubject: info.Config.MaxMsgsPerSubject}, nil
}

func stored(m *jetstream.RawStreamMsg) *Stored {
	header := make(map[string]string, len(m.Header))
	for k, v := range m.Header {
		if len(v) > 0 {
			header[strings.ToLower(k)] = v[0]
		}
	}
	return &Stored{Seq: m.Sequence, Subject: m.Subject, Data: m.Data, Header: header, Time: m.Time}
}

// Get reads one sequence. An absent or expired record is ErrNotFound.
func (c *Client) Get(ctx context.Context, stream string, seq uint64) (*Stored, error) {
	if seq == 0 {
		return nil, ErrNotFound
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	s, err := c.stream(ctx, stream)
	if err != nil {
		return nil, err
	}
	m, err := s.GetMsg(ctx, seq)
	if err != nil {
		return nil, classify(err)
	}
	return stored(m), nil
}

// Last reads the newest record on a subject (wildcards allowed).
func (c *Client) Last(ctx context.Context, stream, subject string) (*Stored, error) {
	ctx, cancel := c.bound(ctx)
	defer cancel()
	s, err := c.stream(ctx, stream)
	if err != nil {
		return nil, err
	}
	m, err := s.GetLastMsgForSubject(ctx, subject)
	if err != nil {
		return nil, classify(err)
	}
	return stored(m), nil
}

// Next reads the first record at or after from that matches subject.
func (c *Client) Next(ctx context.Context, stream string, from uint64, subject string) (*Stored, error) {
	if from == 0 {
		from = 1
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	s, err := c.stream(ctx, stream)
	if err != nil {
		return nil, err
	}
	m, err := s.GetMsg(ctx, from, jetstream.WithGetMsgSubject(subject))
	if err != nil {
		return nil, classify(err)
	}
	return stored(m), nil
}

// Ack is a publish acknowledgement.
type Ack struct {
	Stream    string
	Sequence  uint64
	Duplicate bool
}

// Publish stores one record. Fences ride in header (Nats-Expected-*). A
// server refusal is an *APIError (definite: nothing stored); a transport
// failure is ErrUnavailable (the outcome is unknown and must be reconciled
// by the caller, never replayed blindly).
func (c *Client) Publish(ctx context.Context, subject string, data []byte, header map[string]string) (Ack, error) {
	s := c.live()
	if s == nil {
		return Ack{}, ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	msg := &nats.Msg{Subject: subject, Data: data, Header: nats.Header{}}
	for k, v := range header {
		msg.Header.Set(k, v)
	}
	ack, err := s.js.PublishMsg(ctx, msg)
	if err != nil {
		return Ack{}, classify(err)
	}
	return Ack{Stream: ack.Stream, Sequence: ack.Sequence, Duplicate: ack.Duplicate}, nil
}

// Record is one part of an atomic batch.
type Record struct {
	Subject string
	Data    []byte
	Header  map[string]string
}

// Commit stores records as one JetStream atomic batch fenced on the stream's
// last sequence. It returns the final sequence, which must equal
// revision+len(records). beforeCommit runs immediately before the committing
// part is sent: callers use it to mark the outcome unknown. Transport errors
// are never replayed here.
func (c *Client) Commit(ctx context.Context, revision uint64, records []Record, beforeCommit func() error) (uint64, error) {
	if len(records) < 2 {
		return 0, errors.New("natsclient: a batch needs at least two parts")
	}
	s := c.live()
	if s == nil {
		return 0, ErrUnavailable
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return 0, err
	}
	batch := hex.EncodeToString(id[:])
	var committed uint64
	for i, rec := range records {
		part, final := i+1, i == len(records)-1
		msg := &nats.Msg{Subject: rec.Subject, Data: rec.Data, Header: nats.Header{}}
		for k, v := range rec.Header {
			switch k {
			case "Nats-Batch-Id", "Nats-Batch-Sequence", "Nats-Batch-Commit", "Nats-Expected-Last-Sequence":
				return 0, errors.New("natsclient: records may not set batch control headers")
			}
			msg.Header.Set(k, v)
		}
		msg.Header.Set("Nats-Batch-Id", batch)
		msg.Header.Set("Nats-Batch-Sequence", strconv.Itoa(part))
		if part == 1 {
			msg.Header.Set("Nats-Expected-Last-Sequence", strconv.FormatUint(revision, 10))
		}
		if final {
			msg.Header.Set("Nats-Batch-Commit", "1")
			if beforeCommit != nil {
				if err := beforeCommit(); err != nil {
					return 0, err
				}
			}
		}
		rctx, cancel := c.bound(ctx)
		reply, err := s.nc.RequestMsgWithContext(rctx, msg)
		cancel()
		if err != nil {
			return 0, classify(err)
		}
		if len(reply.Data) == 0 {
			if final {
				return 0, errors.New("natsclient: missing JetStream commit response")
			}
			continue
		}
		var body struct {
			Error *struct {
				Code        int    `json:"code"`
				ErrCode     int    `json:"err_code"`
				Description string `json:"description"`
			} `json:"error"`
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(reply.Data, &body) != nil {
			return 0, errors.New("natsclient: invalid JetStream response")
		}
		if body.Error != nil {
			return 0, &APIError{Code: body.Error.Code, ErrCode: body.Error.ErrCode, Description: body.Error.Description}
		}
		if !final {
			return 0, errors.New("natsclient: unexpected JetStream staging response")
		}
		committed = body.Seq
	}
	if committed != revision+uint64(len(records)) {
		return 0, errors.New("natsclient: invalid JetStream commit sequence")
	}
	return committed, nil
}

// ScanOptions selects one non-overlapping filter set. Overlapping filters in
// a single consumer are refused by the server, so callers scan each set
// separately and merge.
type ScanOptions struct {
	Stream      string
	Filters     []string
	StartSeq    uint64    // 0 with a zero StartTime reads from the beginning
	StartTime   time.Time // BY_START_TIME when set
	LastPerSubj bool      // DeliverLastPerSubject
	Ceiling     uint64    // stop after this stream sequence; 0 = no ceiling
	HeadersOnly bool
	Batch       int
}

// Scan visits matching records in stream order until fn returns false, the
// ceiling is passed, or the snapshot taken at start is consumed.
func (c *Client) Scan(ctx context.Context, opt ScanOptions, fn func(*Stored) bool) error {
	if len(opt.Filters) == 0 {
		return errors.New("natsclient: scan needs a filter")
	}
	s := c.live()
	if s == nil {
		return ErrUnavailable
	}
	cctx, cancel := c.bound(ctx)
	cfg := jetstream.ConsumerConfig{AckPolicy: jetstream.AckNonePolicy, InactiveThreshold: 30 * time.Second, HeadersOnly: opt.HeadersOnly}
	if len(opt.Filters) == 1 {
		cfg.FilterSubject = opt.Filters[0]
	} else {
		cfg.FilterSubjects = opt.Filters
	}
	switch {
	case opt.LastPerSubj:
		cfg.DeliverPolicy = jetstream.DeliverLastPerSubjectPolicy
	case !opt.StartTime.IsZero():
		cfg.DeliverPolicy, cfg.OptStartTime = jetstream.DeliverByStartTimePolicy, &opt.StartTime
	case opt.StartSeq > 1:
		cfg.DeliverPolicy, cfg.OptStartSeq = jetstream.DeliverByStartSequencePolicy, opt.StartSeq
	default:
		cfg.DeliverPolicy = jetstream.DeliverAllPolicy
	}
	consumer, err := s.js.CreateConsumer(cctx, opt.Stream, cfg)
	cancel()
	if err != nil {
		return classify(err)
	}
	info := consumer.CachedInfo()
	defer c.deleteConsumer(opt.Stream, info.Name)
	remaining := info.NumPending
	size := opt.Batch
	if size <= 0 {
		size = 256
	}
	for remaining > 0 {
		want := int(remaining)
		if want > size {
			want = size
		}
		batch, err := consumer.Fetch(want, jetstream.FetchMaxWait(c.timeout))
		if err != nil {
			return classify(err)
		}
		got := 0
		for msg := range batch.Messages() {
			got++
			meta, err := msg.Metadata()
			if err != nil {
				return err
			}
			if opt.Ceiling != 0 && meta.Sequence.Stream > opt.Ceiling {
				return nil
			}
			header := make(map[string]string, len(msg.Headers()))
			for k, v := range msg.Headers() {
				if len(v) > 0 {
					header[strings.ToLower(k)] = v[0]
				}
			}
			if !fn(&Stored{Seq: meta.Sequence.Stream, Subject: msg.Subject(), Data: msg.Data(), Header: header, Time: meta.Timestamp}) {
				return nil
			}
			if opt.Ceiling != 0 && meta.Sequence.Stream == opt.Ceiling {
				return nil
			}
		}
		if err := batch.Error(); err != nil {
			return classify(err)
		}
		if got == 0 {
			return fmt.Errorf("%w: scan did not complete", ErrUnavailable)
		}
		remaining -= uint64(got)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

func (c *Client) deleteConsumer(stream, name string) {
	_ = c.DeleteConsumer(context.Background(), stream, name)
}

// ConsumerInfo is the subset the engine reads.
type ConsumerInfo struct {
	Name          string
	Filters       []string
	Metadata      map[string]string
	Paused        bool
	NumPending    uint64
	NumAckPending int
}

// Consumer reads a durable consumer.
func (c *Client) Consumer(ctx context.Context, stream, name string) (*ConsumerInfo, error) {
	s := c.live()
	if s == nil {
		return nil, ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	cons, err := s.js.Consumer(ctx, stream, name)
	if err != nil {
		return nil, classify(err)
	}
	info, err := cons.Info(ctx)
	if err != nil {
		return nil, classify(err)
	}
	filters := info.Config.FilterSubjects
	if len(filters) == 0 && info.Config.FilterSubject != "" {
		filters = []string{info.Config.FilterSubject}
	}
	return &ConsumerInfo{Name: info.Name, Filters: filters, Metadata: info.Config.Metadata, Paused: info.Paused,
		NumPending: info.NumPending, NumAckPending: info.NumAckPending}, nil
}

// DurableConfig creates or updates a durable explicit-ack pull consumer.
type DurableConfig struct {
	Stream   string
	Name     string
	Filters  []string
	Metadata map[string]string
}

// Upsert creates or updates the durable consumer in place.
func (c *Client) Upsert(ctx context.Context, cfg DurableConfig) error {
	s := c.live()
	if s == nil {
		return ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	jc := jetstream.ConsumerConfig{Durable: cfg.Name, DeliverPolicy: jetstream.DeliverAllPolicy,
		AckPolicy: jetstream.AckExplicitPolicy, MaxDeliver: -1, Metadata: cfg.Metadata}
	if len(cfg.Filters) == 1 {
		jc.FilterSubject = cfg.Filters[0]
	} else {
		jc.FilterSubjects = cfg.Filters
	}
	_, err := s.js.CreateOrUpdateConsumer(ctx, cfg.Stream, jc)
	return classify(err)
}

// Pause pauses a durable consumer until the deadline; a zero time resumes it.
// A missing consumer is ErrNotFound.
func (c *Client) Pause(ctx context.Context, stream, name string, until time.Time) error {
	s := c.live()
	if s == nil {
		return ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	if until.IsZero() {
		_, err := s.js.ResumeConsumer(ctx, stream, name)
		return classify(err)
	}
	_, err := s.js.PauseConsumer(ctx, stream, name, until)
	return classify(err)
}

// Waker signals when new records arrive on its subjects. It is created before
// the caller's next read so nothing stored afterwards can be missed.
type Waker struct {
	C      <-chan struct{}
	cancel context.CancelFunc
	client *Client
	subs   []wakeSub
	wg     sync.WaitGroup
}

type wakeSub struct {
	stream, name string
}

// Wake starts one ephemeral DeliverNew consumer per group. It returns a nil
// Waker and no error when the consumers cannot be made; callers fall back to
// timed re-reads.
func (c *Client) Wake(ctx context.Context, groups map[string][]string) *Waker {
	s := c.live()
	if s == nil {
		return nil
	}
	signal := make(chan struct{}, 1)
	wctx, cancel := context.WithCancel(context.Background())
	w := &Waker{C: signal, cancel: cancel, client: c}
	for stream, filters := range groups {
		cctx, ccancel := c.bound(ctx)
		cfg := jetstream.ConsumerConfig{AckPolicy: jetstream.AckNonePolicy, DeliverPolicy: jetstream.DeliverNewPolicy, InactiveThreshold: 60 * time.Second}
		if len(filters) == 1 {
			cfg.FilterSubject = filters[0]
		} else {
			cfg.FilterSubjects = filters
		}
		cons, err := s.js.CreateConsumer(cctx, stream, cfg)
		ccancel()
		if err != nil {
			cancel()
			w.close()
			return nil
		}
		w.subs = append(w.subs, wakeSub{stream, cons.CachedInfo().Name})
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			for wctx.Err() == nil {
				batch, err := cons.Fetch(1, jetstream.FetchMaxWait(20*time.Second))
				if err != nil {
					select {
					case signal <- struct{}{}:
					default:
					}
					return
				}
				got := false
				for range batch.Messages() {
					got = true
				}
				err = batch.Error()
				// A deleted or unavailable consumer can end a batch
				// immediately. Wake the reader and stop pulling from it.
				failed := err != nil && !errors.Is(err, nats.ErrTimeout) && !errors.Is(err, jetstream.ErrNoMessages)
				if got || failed {
					select {
					case signal <- struct{}{}:
					default:
					}
				}
				if failed {
					return
				}
			}
		}()
	}
	return w
}

// Close stops the pulls and deletes the ephemeral consumers in the background.
func (w *Waker) Close() {
	if w == nil {
		return
	}
	w.cancel()
	w.close()
}

func (w *Waker) close() {
	go func() {
		w.wg.Wait()
		for _, s := range w.subs {
			w.client.deleteConsumer(s.stream, s.name)
		}
	}()
}

// StreamSpec provisions a stream. It mirrors the production layout in
// the test stream configuration.
type StreamSpec struct {
	Name        string
	Subjects    []string
	FileStorage bool
	// Feature flags the message engine depends on.
	AllowMsgTTL, AllowAtomic, AllowSchedules, AllowDirect bool
	// Sources feed this stream from another with subject transforms, as INBOX
	// takes SCH's fire.> as timeout.> and TOPIC takes INBOX's outcome._topic.>.
	Sources []SourceSpec
}

// SourceSpec feeds a stream from another stream's subjects.
type SourceSpec struct {
	Stream                     string
	TransformFrom, TransformTo string
}

// Provision creates or updates the stream. Provisioning is an operations
// task in production; tests and local rigs use it.
func (c *Client) Provision(ctx context.Context, spec StreamSpec) error {
	s := c.live()
	if s == nil {
		return ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	storage := jetstream.MemoryStorage
	if spec.FileStorage {
		storage = jetstream.FileStorage
	}
	cfg := jetstream.StreamConfig{
		Name: spec.Name, Subjects: spec.Subjects, Storage: storage, Retention: jetstream.LimitsPolicy,
		AllowMsgTTL: spec.AllowMsgTTL, AllowAtomicPublish: spec.AllowAtomic, AllowMsgSchedules: spec.AllowSchedules, AllowDirect: spec.AllowDirect,
		Duplicates: 24 * time.Hour,
	}
	for _, s := range spec.Sources {
		src := &jetstream.StreamSource{Name: s.Stream}
		if s.TransformFrom != "" {
			src.SubjectTransforms = []jetstream.SubjectTransformConfig{{Source: s.TransformFrom, Destination: s.TransformTo}}
		}
		cfg.Sources = append(cfg.Sources, src)
	}
	_, err := s.js.CreateOrUpdateStream(ctx, cfg)
	return classify(err)
}

// Pulled is a record delivered to a durable consumer. Reply is the ack
// subject: whoever holds it can confirm or redeliver the record.
type Pulled struct {
	Stored
	Reply string
}

// Pull fetches up to n records for a durable explicit-ack consumer, waiting
// at most wait when none are pending. Records stay unacknowledged.
func (c *Client) Pull(ctx context.Context, stream, name string, n int, wait time.Duration) ([]Pulled, error) {
	s := c.live()
	if s == nil {
		return nil, ErrUnavailable
	}
	cctx, cancel := c.bound(ctx)
	cons, err := s.js.Consumer(cctx, stream, name)
	cancel()
	if err != nil {
		return nil, classify(err)
	}
	batch, err := cons.Fetch(n, jetstream.FetchMaxWait(wait))
	if err != nil {
		return nil, classify(err)
	}
	var out []Pulled
	for msg := range batch.Messages() {
		meta, err := msg.Metadata()
		if err != nil {
			return nil, err
		}
		header := map[string]string{}
		for k, v := range msg.Headers() {
			if len(v) > 0 {
				header[strings.ToLower(k)] = v[0]
			}
		}
		out = append(out, Pulled{Stored: Stored{Seq: meta.Sequence.Stream, Subject: msg.Subject(), Data: msg.Data(), Header: header, Time: meta.Timestamp}, Reply: msg.Reply()})
	}
	if err := batch.Error(); err != nil && !errors.Is(err, nats.ErrTimeout) && !errors.Is(err, jetstream.ErrNoMessages) {
		return out, classify(err)
	}
	return out, nil
}

// Ack sends a raw acknowledgement (+ACK, -NAK) to a delivery's reply subject
// and waits for the server to take it.
func (c *Client) Ack(ctx context.Context, reply string, payload string) error {
	s := c.live()
	if s == nil {
		return ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	_, err := s.nc.RequestWithContext(ctx, reply, []byte(payload))
	return classify(err)
}

// DeleteConsumer removes a durable consumer; a missing one is not an error.
func (c *Client) DeleteConsumer(ctx context.Context, stream, name string) error {
	s := c.live()
	if s == nil {
		return ErrUnavailable
	}
	ctx, cancel := c.bound(ctx)
	defer cancel()
	err := classify(s.js.DeleteConsumer(ctx, stream, name))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
