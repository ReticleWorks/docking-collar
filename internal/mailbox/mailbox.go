// Package mailbox lets agents send each other requests, answers and notices, and
// keeps them in a NATS JetStream stream until they are handled.
package mailbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultDeadline = 24 * time.Hour
	maxBody         = 256 << 10
	maxSubject      = 1000
)

// Kinds of message. A request or a question stays open until its recipient
// resolves it.
const (
	kindRequest  = "request"
	kindQuestion = "question"
	kindNotice   = "notice"
	kindAnswer   = "answer"
	kindStop     = "stop"
	kindOutcome  = "outcome"
)

// States of a request.
const (
	statePending      = "pending"
	stateAcknowledged = "acknowledged"
	stateDone         = "done"
	stateRejected     = "rejected"
	stateDelivered    = "delivered" // any message that needs no reply
)

// Operations is the vocabulary a sender can use to label what a request asks
// for. The label informs the recipient. It grants and blocks nothing.
var Operations = []string{"low_risk", "production_apply", "outward_facing", "live_restart", "live_stop",
	"irreversible", "credential", "destructive", "spend_over_cap"}

// Refusal is an error whose text is safe to show the caller. Nothing was stored.
type Refusal string

func (r Refusal) Error() string { return string(r) }

func refuse(format string, args ...any) error { return Refusal(fmt.Sprintf(format, args...)) }

// Directory answers which agents have a mailbox. It reads the live policy.
type Directory interface {
	// Resolve returns the agent for a name or alias, or "" when it has no mailbox.
	Resolve(name string) string
	// Admin reports whether an agent may see and stop every message.
	Admin(agent string) bool
}

// Mailbox is safe for concurrent use.
type Mailbox struct {
	store     *Store
	directory Directory
}

func New(store *Store, directory Directory) *Mailbox { return &Mailbox{store, directory} }

// message is a stored message. Its ID is its sequence in the stream.
type message struct {
	ID        int64      `json:"-"`
	Created   time.Time  `json:"-"`
	Kind      string     `json:"kind"`
	From      string     `json:"from"`
	To        string     `json:"to,omitempty"`
	Topic     string     `json:"topic,omitempty"`
	Subject   string     `json:"subject"`
	Body      string     `json:"body"`
	ReplyTo   int64      `json:"reply_to,omitempty"`
	Thread    int64      `json:"thread,omitempty"`
	Project   string     `json:"project,omitempty"`
	Operation string     `json:"operation,omitempty"`
	Action    string     `json:"requested_action,omitempty"`
	Deadline  *time.Time `json:"deadline,omitempty"`
	Expires   *time.Time `json:"expires_at,omitempty"`
}

func (m message) open() bool { return m.Kind == kindRequest || m.Kind == kindQuestion }

func (m message) thread() int64 {
	if m.Thread != 0 {
		return m.Thread
	}
	return m.ID
}

// outcome is a stored reply to a request. One copy goes to each other party.
type outcome struct {
	ID      int64     `json:"-"`
	Created time.Time `json:"-"`
	Request int64     `json:"request"`
	Thread  int64     `json:"thread"`
	From    string    `json:"from"`
	To      string    `json:"to"`
	Subject string    `json:"subject"`
	Status  string    `json:"status"`
	Note    string    `json:"note"`
}

func terminal(status string) bool { return status == stateDone || status == stateRejected }

// sent records the messages stored under one request_key.
type sent struct {
	Digest string `json:"digest"`
	First  int64  `json:"first"`
	Count  int64  `json:"count"`
}

var plainToken = regexp.MustCompile("^[A-Za-z0-9_-]+$")

// token makes an agent name safe as one part of a stream subject.
func token(name string) string {
	if plainToken.MatchString(name) {
		return name
	}
	return "~" + hex.EncodeToString([]byte(name))
}

func messageSubject(m message) string {
	if m.Topic != "" {
		return "collar." + m.Topic
	}
	return "collar.dm." + token(m.To) + "." + token(m.From)
}

func outcomeSubject(o outcome) string {
	return "collar.result." + token(o.To) + "." + token(o.From) + "." + strconv.FormatInt(o.Request, 10)
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func keySubject(agent, key string) string {
	return "collar.key." + token(agent) + "." + hash([]byte(key))
}

func decodeMessage(r stored) (message, error) {
	m := message{}
	err := json.Unmarshal(r.data, &m)
	m.ID, m.Created = int64(r.seq), r.at
	return m, err
}

func decodeOutcome(r stored) (outcome, error) {
	o := outcome{}
	err := json.Unmarshal(r.data, &o)
	o.ID, o.Created = int64(r.seq), r.at
	return o, err
}

func isMessage(subject string) bool {
	return strings.HasPrefix(subject, "collar.dm.") || strings.HasPrefix(subject, "collar.topic.")
}

func isOutcome(subject string) bool { return strings.HasPrefix(subject, "collar.result.") }

// visible returns a message the agent sent, received or can read on a topic. A
// status reply stands for the request it answers. Every other ID gives the same
// refusal, so a caller cannot probe for messages of others.
func (b *Mailbox) visible(ctx context.Context, agent string, id int64) (message, error) {
	hidden := refuse("message %d is not visible to %s", id, agent)
	if id < 1 {
		return message{}, hidden
	}
	r, err := b.store.get(ctx, uint64(id))
	if err == nil && isOutcome(r.subject) {
		o, decodeErr := decodeOutcome(r)
		if decodeErr != nil || o.To != agent && o.From != agent {
			return message{}, hidden
		}
		r, err = b.store.get(ctx, uint64(o.Request))
	}
	if errors.Is(err, errNotFound) || err == nil && !isMessage(r.subject) {
		return message{}, hidden
	}
	if err != nil {
		return message{}, err
	}
	m, err := decodeMessage(r)
	if err != nil {
		return message{}, hidden
	}
	if m.From == agent || m.To == agent || b.directory.Admin(agent) {
		return m, nil
	}
	if m.Topic != "" {
		s, err := b.subscription(ctx, agent)
		if err != nil {
			return message{}, err
		}
		if s.covers(m.Topic) {
			return m, nil
		}
	}
	return message{}, hidden
}

// outcomeOf returns the newest reply to a request, or nil.
func (b *Mailbox) outcomeOf(ctx context.Context, id int64) (*outcome, error) {
	r, err := b.store.last(ctx, "collar.result.*.*."+strconv.FormatInt(id, 10))
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o, err := decodeOutcome(r)
	return &o, err
}

// outcomes addresses a reply to the other parties of a request.
func outcomes(m message, from, status, note string) []record {
	parties := []string{m.From}
	if m.To != "" && m.To != m.From {
		parties = append(parties, m.To)
	}
	if len(parties) > 1 {
		parties = slices.DeleteFunc(parties, func(name string) bool { return name == from })
	}
	records := make([]record, 0, len(parties))
	for _, party := range parties {
		o := outcome{Request: m.ID, Thread: m.thread(), From: from, To: party, Subject: m.Subject, Status: status, Note: note}
		records = append(records, record{subject: outcomeSubject(o), value: o})
	}
	return records
}

// SendArgs are the arguments of agent_message_send.
type SendArgs struct {
	To              []string
	Topic           string
	Kind            string
	Subject         string
	Body            string
	ReplyTo         int64
	RequestKey      string `json:"-"`
	DeadlineSeconds *float64
	ExpiresSeconds  float64
	Project         string
	Operation       string
	RequestedAction string
}

// Send stores one message for each recipient. A repeated request_key returns
// the first messages and stores nothing.
func (b *Mailbox) Send(ctx context.Context, agent string, a SendArgs) ([]*Item, error) {
	if a.Kind == "" {
		a.Kind = kindRequest
	}
	if err := a.validate(); err != nil {
		return nil, err
	}
	var parent message
	if a.ReplyTo != 0 {
		var err error
		if parent, err = b.visible(ctx, agent, a.ReplyTo); err != nil {
			return nil, err
		}
	}
	if a.Kind == kindStop {
		if !parent.open() || parent.From != agent && !b.directory.Admin(agent) {
			return nil, refuse("a stop must name, in reply_to, a request that you sent")
		}
		if len(a.To) != 0 || a.Topic != "" {
			return nil, refuse("a stop goes to the recipient of the request; omit to and topic")
		}
		a.Topic = parent.Topic
		if parent.To != "" {
			a.To = []string{parent.To}
		}
	} else if (len(a.To) == 0) == (a.Topic == "") {
		return nil, refuse("name at least one recipient in to, or one topic")
	}
	if a.Topic != "" && !validTopic(a.Topic, false) {
		return nil, refuse("topic must be topic.NAME, with letters, digits, - and _ and with dots between parts")
	}
	recipients := []string{""}
	if a.Topic == "" {
		recipients = recipients[:0]
		for _, name := range a.To {
			resolved := b.directory.Resolve(name)
			if resolved == "" {
				return nil, refuse("unknown recipient %q: no active agent with messages enabled has this name", name)
			}
			recipients = append(recipients, resolved)
		}
		slices.Sort(recipients)
		recipients = slices.Compact(recipients)
	}
	a.To = recipients
	canonical, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	digest := hash(canonical)
	for {
		if a.RequestKey != "" {
			if items, err := b.sentUnder(ctx, agent, a.RequestKey, digest); items != nil || err != nil {
				return items, err
			}
		}
		_, revision, err := b.store.bounds(ctx)
		if err != nil {
			return nil, err
		}
		messages := a.messages(agent, parent, time.Now().UTC())
		records := make([]record, 0, len(messages)+3)
		for i := range messages {
			messages[i].ID, messages[i].Created = int64(revision)+int64(i)+1, time.Now().UTC()
			records = append(records, record{messageSubject(messages[i]), messages[i], time.Duration(a.ExpiresSeconds * float64(time.Second))})
		}
		if a.Kind == kindStop {
			current, err := b.outcomeOf(ctx, parent.ID)
			if err != nil {
				return nil, err
			}
			if current != nil && terminal(current.Status) {
				return nil, refuse("message %d is already %s", parent.ID, current.Status)
			}
			records = append(records, outcomes(parent, agent, stateRejected, "Stopped by "+agent+".")...)
		}
		if a.RequestKey != "" {
			records = append(records, record{subject: keySubject(agent, a.RequestKey),
				value: sent{digest, messages[0].ID, int64(len(messages))}})
		}
		err = b.store.commit(ctx, revision, records)
		if errors.Is(err, errRace) {
			continue
		}
		if err != nil {
			return nil, err
		}
		items := make([]*Item, 0, len(messages))
		for _, m := range messages {
			items = append(items, itemOf(m, nil))
		}
		return items, nil
	}
}

func (a SendArgs) validate() error {
	switch {
	case !slices.Contains([]string{kindRequest, kindQuestion, kindNotice, kindAnswer, kindStop}, a.Kind):
		return refuse("kind must be request, question, notice, answer or stop")
	case strings.TrimSpace(a.Subject) == "" || strings.TrimSpace(a.Body) == "":
		return refuse("subject and body must be nonempty")
	case len(a.Subject) > maxSubject || len(a.Body) > maxBody:
		return refuse("subject is limited to %d bytes and body to %d", maxSubject, maxBody)
	case a.Operation != "" && !slices.Contains(Operations, a.Operation):
		return refuse("operation must be one of: %s", strings.Join(Operations, ", "))
	case (a.Operation == "") != (strings.TrimSpace(a.RequestedAction) == ""):
		return refuse("give operation and requested_action together")
	case a.ExpiresSeconds != 0 && a.Kind != kindNotice:
		return refuse("expires_seconds is only for a notice")
	case a.ExpiresSeconds != 0 && !(a.ExpiresSeconds >= 1 && a.ExpiresSeconds <= maxSeconds):
		return refuse("expires_seconds must be at least 1 and at most %d", maxSeconds)
	case a.DeadlineSeconds != nil && a.Kind != kindRequest && a.Kind != kindQuestion:
		return refuse("deadline_seconds is only for a request or a question")
	case a.DeadlineSeconds != nil && !(*a.DeadlineSeconds >= 0 && *a.DeadlineSeconds <= maxSeconds):
		return refuse("deadline_seconds must be at least 0 and at most %d", maxSeconds)
	case len(a.To) > 100:
		return refuse("a message can have at most 100 recipients")
	}
	return nil
}

// maxSeconds is ten years. It keeps a time in range.
const maxSeconds = 10 * 365 * 24 * 60 * 60

func (a SendArgs) messages(agent string, parent message, now time.Time) []message {
	m := message{Kind: a.Kind, From: agent, Topic: a.Topic, Subject: a.Subject, Body: a.Body,
		ReplyTo: parent.ID, Thread: parent.thread(), Project: a.Project, Operation: a.Operation, Action: a.RequestedAction}
	after := func(seconds float64) *time.Time {
		t := now.Add(time.Duration(seconds * float64(time.Second))).Truncate(time.Second)
		return &t
	}
	if m.open() {
		m.Deadline = after(defaultDeadline.Seconds())
		if a.DeadlineSeconds != nil {
			m.Deadline = after(*a.DeadlineSeconds)
		}
	}
	if a.ExpiresSeconds != 0 {
		m.Expires = after(a.ExpiresSeconds)
	}
	messages := make([]message, len(a.To))
	for i, name := range a.To {
		messages[i] = m
		messages[i].To = name
	}
	return messages
}

// sentUnder returns the messages already stored under a key, or nil. An empty
// digest accepts any content.
func (b *Mailbox) sentUnder(ctx context.Context, agent, key, digest string) ([]*Item, error) {
	r, err := b.store.last(ctx, keySubject(agent, key))
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var prior sent
	if err := json.Unmarshal(r.data, &prior); err != nil {
		return nil, err
	}
	if digest != "" && digest != prior.Digest {
		return nil, refuse("request_key was already used for a different message")
	}
	items := make([]*Item, 0, prior.Count)
	for id := prior.First; id < prior.First+prior.Count; id++ {
		r, err := b.store.get(ctx, uint64(id))
		if errors.Is(err, errNotFound) {
			items = append(items, &Item{ID: id, State: "expired", Duplicate: true})
			continue
		}
		if err != nil {
			return nil, err
		}
		m, err := decodeMessage(r)
		if err != nil {
			return nil, err
		}
		current, err := b.outcomeOf(ctx, id)
		if err != nil {
			return nil, err
		}
		item := itemOf(m, current)
		item.Duplicate = true
		items = append(items, item)
	}
	return items, nil
}

// Reply records a status for a request. The first done or rejected is final.
// The sender can withdraw a request with either of them.
func (b *Mailbox) Reply(ctx context.Context, agent string, id int64, status, note string) (*Item, error) {
	if status != stateAcknowledged && !terminal(status) {
		return nil, refuse("status must be acknowledged, done or rejected")
	}
	if strings.TrimSpace(note) == "" || len(note) > maxBody {
		return nil, refuse("note must be nonempty and at most %d bytes", maxBody)
	}
	for {
		_, revision, err := b.store.bounds(ctx)
		if err != nil {
			return nil, err
		}
		m, err := b.visible(ctx, agent, id)
		if err != nil {
			return nil, err
		}
		if !m.open() {
			return nil, refuse("message %d is not a request", id)
		}
		if m.From == agent && m.To != agent && status == stateAcknowledged {
			return nil, refuse("only the recipient can acknowledge; the sender can withdraw with done or rejected")
		}
		current, err := b.outcomeOf(ctx, m.ID)
		if err != nil {
			return nil, err
		}
		if current != nil && current.From == agent && current.Status == status && current.Note == note {
			item := itemOf(m, current)
			item.Duplicate = true
			return item, nil
		}
		if current != nil && terminal(current.Status) {
			return nil, refuse("message %d is already %s", m.ID, current.Status)
		}
		err = b.store.commit(ctx, revision, outcomes(m, agent, status, note))
		if errors.Is(err, errRace) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return itemOf(m, &outcome{From: agent, Status: status, Note: note}), nil
	}
}
