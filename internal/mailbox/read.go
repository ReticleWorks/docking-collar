package mailbox

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxWait keeps a waiting call inside the 60-second limit of a tool call.
	MaxWait      = 45 * time.Second
	pollInterval = 15 * time.Second // a fallback for a missed signal
	maxPage      = 100
)

// Item is a message as an agent sees it.
type Item struct {
	ID        int64      `json:"message_id"`
	Kind      string     `json:"kind,omitempty"`
	Sender    string     `json:"sender,omitempty"`
	To        string     `json:"to,omitempty"`
	Topic     string     `json:"topic,omitempty"`
	Subject   string     `json:"subject,omitempty"`
	Body      string     `json:"body,omitempty"`
	State     string     `json:"state"`
	Note      string     `json:"note,omitempty"`
	Responder string     `json:"responder,omitempty"`
	ReplyTo   int64      `json:"reply_to,omitempty"`
	Thread    int64      `json:"thread,omitempty"`
	Project   string     `json:"project,omitempty"`
	Operation string     `json:"operation,omitempty"`
	Risk      string     `json:"risk_class,omitempty"`
	Action    string     `json:"requested_action,omitempty"`
	Created   *time.Time `json:"created_at,omitempty"`
	Deadline  *time.Time `json:"deadline,omitempty"`
	Overdue   bool       `json:"overdue,omitempty"`
	Expires   *time.Time `json:"expires_at,omitempty"`
	AckID     string     `json:"ack_id,omitempty"`
	Duplicate bool       `json:"duplicate"`
}

func itemOf(m message, reply *outcome) *Item {
	item := &Item{ID: m.ID, Kind: m.Kind, Sender: m.From, To: m.To, Topic: m.Topic, Subject: m.Subject, Body: m.Body,
		State: stateDelivered, ReplyTo: m.ReplyTo, Thread: m.thread(), Project: m.Project, Operation: m.Operation,
		Action: m.Action, Created: &m.Created, Deadline: m.Deadline, Expires: m.Expires}
	if m.Operation != "" {
		item.Risk = "high"
		if m.Operation == "low_risk" {
			item.Risk = "low"
		}
	}
	if m.open() {
		item.State = statePending
		if reply != nil {
			item.State, item.Note, item.Responder = reply.Status, reply.Note, reply.From
		}
		item.Overdue = !terminal(item.State) && m.Deadline != nil && m.Deadline.Before(time.Now())
	}
	return item
}

func itemOfOutcome(o outcome) *Item {
	return &Item{ID: o.ID, Kind: kindOutcome, Sender: o.From, To: o.To, Subject: o.Subject, State: o.Status, Note: o.Note,
		ReplyTo: o.Request, Thread: o.Thread, Created: &o.Created}
}

// box is everything an agent sent and received directly, by message ID.
type box struct {
	messages []message
	outcomes []outcome
	latest   map[int64]*outcome
}

func (b *Mailbox) load(ctx context.Context, agent string, sentTopics bool) (box, error) {
	me := token(agent)
	seen := map[uint64]stored{}
	keep := func(r stored) (bool, error) {
		seen[r.seq] = r
		return true, nil
	}
	// A message an agent sent to itself matches both sets, so each has its own scan.
	sets := [][]string{{"collar.dm." + me + ".*", "collar.result." + me + ".*.*"}, {"collar.dm.*." + me, "collar.result.*." + me + ".*"}}
	if sentTopics {
		sets = append(sets, []string{"collar.topic.>"})
	}
	for _, filters := range sets {
		if err := b.store.scan(ctx, filters, 0, time.Time{}, keep); err != nil {
			return box{}, err
		}
	}
	return openBox(seen, func(m message) bool { return m.From == agent || m.To == agent }), nil
}

func openBox(records map[uint64]stored, mine func(message) bool) box {
	out := box{latest: map[int64]*outcome{}}
	for _, r := range records {
		if isOutcome(r.subject) {
			if o, err := decodeOutcome(r); err == nil {
				out.outcomes = append(out.outcomes, o)
			}
		} else if m, err := decodeMessage(r); err == nil && mine(m) {
			out.messages = append(out.messages, m)
		}
	}
	slices.SortFunc(out.messages, func(a, b message) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(out.outcomes, func(a, b outcome) int { return cmp.Compare(a.ID, b.ID) })
	for i := range out.outcomes {
		out.latest[out.outcomes[i].Request] = &out.outcomes[i]
	}
	return out
}

// Query selects a page of messages: newest first, or for a wait what is new,
// oldest first, and then the open requests from before.
type Query struct {
	Sent     bool
	Status   string        // "", pending, open, acknowledged, done or rejected
	Before   int64         // return messages with a smaller ID; 0 starts at the newest
	Limit    int           // 1 to 100
	Wait     time.Duration // wait this long, at most MaxWait, for a first message
	Notices  bool          // include notices of subscribed topics
	Confirm  []string      // ack_id values of notices that were handled
	NewSince int64         // with ForWait, the ID after which answers and replies are new
	ForWait  bool          // return open requests and everything new
}

type Page struct {
	Messages []*Item `json:"messages"`
	Notices  []*Item `json:"notices,omitempty"`
	// NextOffset is the offset of the next page, or null at the end and for a wait.
	NextOffset *int64 `json:"next_offset"`
	// Cursor is the position from which the next wait misses nothing.
	Cursor int64 `json:"cursor,omitempty"`
}

// Read returns one page. With a wait it returns as soon as a page has a message.
func (b *Mailbox) Read(ctx context.Context, agent string, q Query) (*Page, error) {
	if q.Limit < 1 {
		return nil, refuse("limit must be at least 1")
	}
	q.Limit = min(q.Limit, maxPage)
	if q.Before < 0 || q.NewSince < 0 || q.Wait < 0 {
		return nil, refuse("offset, after and wait times must not be negative")
	}
	if err := b.confirm(ctx, agent, q.Confirm); err != nil {
		return nil, err
	}
	expired := time.After(min(q.Wait, MaxWait))
	var arrived <-chan struct{}
	if q.Wait > 0 {
		me := token(agent)
		filters := []string{"collar.dm." + me + ".*", "collar.result." + me + ".*.*"}
		if q.Notices {
			filters = append(filters, "collar.topic.>")
		}
		signal, stop, err := b.store.watch(ctx, filters)
		if err != nil {
			return nil, err
		}
		defer stop()
		arrived = signal
	}
	if q.ForWait && q.NewSince == 0 {
		_, last, err := b.store.bounds(ctx)
		if err != nil {
			return nil, err
		}
		q.NewSince = int64(last)
	}
	for {
		page, err := b.page(ctx, agent, q)
		if err != nil || len(page.Messages) != 0 || len(page.Notices) != 0 || q.Wait == 0 {
			return page, err
		}
		select {
		case <-expired:
			return page, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-arrived:
		case <-time.After(pollInterval):
		}
	}
}

func (b *Mailbox) page(ctx context.Context, agent string, q Query) (*Page, error) {
	_, last, err := b.store.bounds(ctx)
	if err != nil {
		return nil, err
	}
	mail, err := b.load(ctx, agent, q.Sent)
	if err != nil {
		return nil, err
	}
	var items []*Item
	for _, m := range mail.messages {
		item := itemOf(m, mail.latest[m.ID])
		if q.Sent && m.From == agent || !q.Sent && m.To == agent {
			if q.ForWait && item.State == stateDelivered && m.ID > q.NewSince || q.matches(item) {
				items = append(items, item)
			}
		}
	}
	for _, o := range mail.outcomes {
		if !q.Sent && o.To == agent && (q.Status == "" || q.ForWait && o.ID > q.NewSince) {
			items = append(items, itemOfOutcome(o))
		}
	}
	if q.ForWait {
		slices.SortFunc(items, func(a, b *Item) int { return cmp.Compare(a.ID, b.ID) })
		// New messages go before the open requests that a wait repeats, so a
		// backlog cannot hide them. The cursor stops at the last one that fits.
		old := slices.IndexFunc(items, func(i *Item) bool { return i.ID > q.NewSince })
		if old < 0 {
			old = len(items)
		}
		fresh := len(items) - old
		items = append(slices.Clone(items[old:]), items[:old]...)
		if fresh > q.Limit {
			last = uint64(items[q.Limit-1].ID)
		}
		items = items[:min(len(items), q.Limit)]
	} else {
		slices.SortFunc(items, func(a, b *Item) int { return cmp.Compare(b.ID, a.ID) })
	}
	if q.Before > 0 {
		items = slices.DeleteFunc(items, func(i *Item) bool { return i.ID >= q.Before })
	}
	page := &Page{Messages: items[:min(len(items), q.Limit)], Cursor: int64(last)}
	if page.Messages == nil {
		page.Messages = []*Item{}
	}
	if len(items) > q.Limit {
		page.NextOffset = &items[q.Limit-1].ID
	}
	if q.Notices {
		page.Notices, err = b.notices(ctx, agent, q.Limit)
	}
	return page, err
}

func (q Query) matches(item *Item) bool {
	switch q.Status {
	case "", item.State:
		return true
	case "open":
		return item.State == statePending || item.State == stateAcknowledged
	}
	return false
}

// Get returns one message of the agent's inbox or sent box.
func (b *Mailbox) Get(ctx context.Context, agent string, id int64) (*Item, error) {
	r, err := b.store.get(ctx, uint64(max(id, 0)))
	if err == nil && isOutcome(r.subject) {
		if o, err := decodeOutcome(r); err == nil && (o.To == agent || o.From == agent) {
			return itemOfOutcome(o), nil
		}
	}
	m, err := b.visible(ctx, agent, id)
	if err != nil {
		return nil, err
	}
	reply, err := b.outcomeOf(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	return itemOf(m, reply), nil
}

// Sent returns what was stored under a request key, with its progress.
func (b *Mailbox) Sent(ctx context.Context, agent, key string) (any, error) {
	items, err := b.sentUnder(ctx, agent, key, "")
	if err != nil {
		return nil, err
	}
	if items == nil {
		return map[string]any{"found": false, "messages": []any{}}, nil
	}
	return map[string]any{"found": true, "messages": items}, nil
}

// Overview lists the requests that nobody has finished, without their bodies.
type Overview struct {
	Unacknowledged []*Item `json:"unacknowledged"`
	Acknowledged   []*Item `json:"acknowledged"`
	Overdue        []*Item `json:"overdue"`
}

// View covers the agent's own requests, or every request for an administrator.
func (b *Mailbox) View(ctx context.Context, agent string, all bool, id int64) (*Overview, error) {
	var mail box
	var err error
	if all {
		if !b.directory.Admin(agent) {
			return nil, refuse("scope=all needs messages_admin in the policy")
		}
		records := map[uint64]stored{}
		err = b.store.scan(ctx, []string{"collar.dm.>", "collar.topic.>", "collar.result.>"}, 0, time.Time{}, func(r stored) (bool, error) {
			records[r.seq] = r
			return true, nil
		})
		mail = openBox(records, func(message) bool { return true })
	} else {
		mail, err = b.load(ctx, agent, true)
	}
	if err != nil {
		return nil, err
	}
	out := &Overview{[]*Item{}, []*Item{}, []*Item{}}
	for _, m := range mail.messages {
		if !m.open() || id != 0 && m.ID != id {
			continue
		}
		item := itemOf(m, mail.latest[m.ID])
		item.Body = ""
		if item.Overdue {
			out.Overdue = append(out.Overdue, item)
		}
		switch item.State {
		case statePending:
			out.Unacknowledged = append(out.Unacknowledged, item)
		case stateAcknowledged:
			out.Acknowledged = append(out.Acknowledged, item)
		}
	}
	return out, nil
}

// Replayed is a stretch of a topic or a thread, oldest first.
type Replayed struct {
	Messages []*Item `json:"messages"`
	// Cursor is the value of since that continues after these messages.
	Cursor int64 `json:"cursor"`
	// Gap reports that older messages were removed before this read.
	Gap bool `json:"gap"`
}

// Replay reads a topic, or the thread of a visible message, after an ID or a time.
func (b *Mailbox) Replay(ctx context.Context, agent, topic string, thread int64, after int64, since time.Time) (*Replayed, error) {
	if (topic == "") == (thread == 0) {
		return nil, refuse("give either topic or thread")
	}
	if topic != "" && !validTopic(topic, true) {
		return nil, refuse("topic must be topic.NAME; * stands for one part and a final > for the rest")
	}
	if after < 0 {
		return nil, refuse("since must not be negative")
	}
	first, _, err := b.store.bounds(ctx)
	if err != nil {
		return nil, err
	}
	out := &Replayed{Messages: []*Item{}, Cursor: after}
	if since.IsZero() {
		out.Gap = first > uint64(after)+1
	} else if oldest, err := b.store.get(ctx, first); err == nil {
		out.Gap = first > 1 && oldest.at.After(since)
	}
	add := func(item *Item) {
		if item.ID > after && item.Created.After(since) {
			out.Messages = append(out.Messages, item)
			out.Cursor = max(out.Cursor, item.ID)
		}
	}
	visit := func(r stored) (bool, error) {
		if m, err := decodeMessage(r); err == nil && (thread == 0 || m.thread() == thread) {
			add(itemOf(m, nil))
		}
		return len(out.Messages) < maxReplay, nil
	}
	if topic != "" {
		return out, b.store.scan(ctx, []string{"collar." + topic}, uint64(after)+1, since, visit)
	}
	root, err := b.visible(ctx, agent, thread)
	if err != nil {
		return nil, err
	}
	thread = root.thread()
	mail, err := b.load(ctx, agent, false)
	if err != nil {
		return nil, err
	}
	for _, m := range mail.messages {
		if m.thread() == thread {
			add(itemOf(m, mail.latest[m.ID]))
		}
	}
	for _, o := range mail.outcomes {
		if o.Thread == thread {
			add(itemOfOutcome(o))
		}
	}
	if root.Topic != "" {
		if err := b.store.scan(ctx, []string{"collar." + root.Topic}, uint64(after)+1, since, visit); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out.Messages, func(a, b *Item) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

const maxReplay = 1000

// validTopic accepts topic.NAME with dots between parts. A pattern can also
// hold * for one part and a final > for the rest.
func validTopic(topic string, pattern bool) bool {
	parts := strings.Split(topic, ".")
	if len(topic) > 255 || len(parts) < 2 || parts[0] != "topic" {
		return false
	}
	for i, part := range parts[1:] {
		wildcard := pattern && (part == "*" || part == ">" && i == len(parts)-2)
		if !wildcard && !plainToken.MatchString(part) {
			return false
		}
	}
	return true
}

func topicMatches(pattern, topic string) bool {
	p, t := strings.Split(pattern, "."), strings.Split(topic, ".")
	for i, part := range p {
		if part == ">" {
			return i < len(t)
		}
		if i >= len(t) || part != "*" && part != t[i] {
			return false
		}
	}
	return len(p) == len(t)
}

// subscription is an agent's topics, how far it confirmed them, and its pause.
type subscription struct {
	// Topics maps a pattern to the stream position at which it was added.
	Topics    map[string]int64 `json:"topics"`
	Confirmed int64            `json:"confirmed"`
	Paused    time.Time        `json:"paused_until"`
}

func (s subscription) covers(topic string) bool {
	for pattern := range s.Topics {
		if topicMatches(pattern, topic) {
			return true
		}
	}
	return false
}

func (s subscription) wants(m message) bool {
	for pattern, start := range s.Topics {
		if m.ID > start && topicMatches(pattern, m.Topic) {
			return true
		}
	}
	return false
}

func subscriptionSubject(agent string) string { return "collar.sub." + token(agent) }

func (b *Mailbox) subscription(ctx context.Context, agent string) (subscription, error) {
	s := subscription{Topics: map[string]int64{}}
	r, err := b.store.last(ctx, subscriptionSubject(agent))
	if errors.Is(err, errNotFound) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(r.data, &s)
	return s, err
}

// update changes the subscription record. change returns false to leave it.
func (b *Mailbox) update(ctx context.Context, agent string, change func(s *subscription, last int64) bool) (subscription, error) {
	for {
		_, last, err := b.store.bounds(ctx)
		if err != nil {
			return subscription{}, err
		}
		s, err := b.subscription(ctx, agent)
		if err != nil || !change(&s, int64(last)) {
			return s, err
		}
		err = b.store.commit(ctx, last, []record{{subject: subscriptionSubject(agent), value: s}})
		if !errors.Is(err, errRace) {
			return s, err
		}
	}
}

// Subscribe adds or removes a topic. A new subscription starts with the next notice.
func (b *Mailbox) Subscribe(ctx context.Context, agent, topic string, add bool) (any, error) {
	if !validTopic(topic, true) {
		return nil, refuse("topic must be topic.NAME; * stands for one part and a final > for the rest")
	}
	s, err := b.update(ctx, agent, func(s *subscription, last int64) bool {
		if _, exists := s.Topics[topic]; exists == add {
			return false
		}
		if add {
			s.Topics[topic] = last
		} else {
			delete(s.Topics, topic)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	topics := make([]string, 0, len(s.Topics))
	for name := range s.Topics {
		topics = append(topics, name)
	}
	slices.Sort(topics)
	return map[string]any{"subscriptions": topics}, nil
}

// Pause holds the agent's notices back until a time. A zero time resumes them.
func (b *Mailbox) Pause(ctx context.Context, agent string, until time.Time) (any, error) {
	if !until.IsZero() && !until.After(time.Now()) {
		return nil, refuse("until must be in the future")
	}
	_, err := b.update(ctx, agent, func(s *subscription, _ int64) bool {
		changed := !s.Paused.Equal(until)
		s.Paused = until
		return changed
	})
	if err != nil {
		return nil, err
	}
	if until.IsZero() {
		return map[string]any{"paused_until": nil}, nil
	}
	return map[string]any{"paused_until": until}, nil
}

// confirm marks every notice up to the newest ack_id as handled.
func (b *Mailbox) confirm(ctx context.Context, agent string, tokens []string) error {
	newest := int64(0)
	for _, t := range tokens {
		id, err := strconv.ParseInt(strings.TrimPrefix(t, "notice-"), 10, 64)
		if err != nil || id < 1 {
			return refuse("notice_ack takes the ack_id values of notices")
		}
		newest = max(newest, id)
	}
	if newest == 0 {
		return nil
	}
	_, err := b.update(ctx, agent, func(s *subscription, last int64) bool {
		newest = min(newest, last)
		changed := newest > s.Confirmed
		s.Confirmed = max(newest, s.Confirmed)
		return changed
	})
	return err
}

// notices returns the oldest unconfirmed notices of the subscribed topics.
func (b *Mailbox) notices(ctx context.Context, agent string, limit int) ([]*Item, error) {
	s, err := b.subscription(ctx, agent)
	if err != nil || len(s.Topics) == 0 || s.Paused.After(time.Now()) {
		return nil, err
	}
	filter := "collar.topic.>"
	if len(s.Topics) == 1 {
		for topic := range s.Topics {
			filter = "collar." + topic
		}
	}
	var items []*Item
	err = b.store.scan(ctx, []string{filter}, uint64(s.Confirmed)+1, time.Time{}, func(r stored) (bool, error) {
		if m, err := decodeMessage(r); err == nil && m.From != agent && s.wants(m) {
			item := itemOf(m, nil)
			item.AckID = "notice-" + strconv.FormatInt(m.ID, 10)
			items = append(items, item)
		}
		return len(items) < limit, nil
	})
	return items, err
}
