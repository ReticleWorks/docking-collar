package msgengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/transport/natsclient"
)

func shaHex(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }

func sessionSubject(row, session string) string {
	return "outcome._session." + row + "." + shaHex(session)
}
func leaseSubject(row, session, generation string) string {
	return "outcome._lease." + row + "." + shaHex(session) + "." + shaHex(generation)
}
func claimSubject(id int64) string    { return "outcome._claim." + strconv.FormatInt(id, 10) }
func fallbackSubject(id int64) string { return "outcome._fallback." + strconv.FormatInt(id, 10) }

// Obs is a session's observed liveness. A lapsed lease is UNOBSERVED, never
// proof the session ended; unreadable evidence stays UNKNOWN.
type Obs struct {
	Status string
	// Since is the RFC 3339 instant the lease lapsed. SinceKnown with an empty
	// Since reads null: the heartbeat record expired and cannot say when.
	Since      string
	SinceKnown bool
}

// observation never invents liveness: it reads the registration, then the
// generation's lease record.
func (e *Engine) observation(ctx context.Context, row, session string, f *found) (Obs, error) {
	var err error
	if f == nil {
		if f, err = e.record(ctx, sessionSubject(row, session)); err != nil {
			return Obs{}, err
		}
	}
	if f == nil {
		return Obs{Status: "UNKNOWN"}, nil
	}
	entry := f.rec
	if entry.s("row") != row || entry.s("session") != session || entry.s("generation") == "" {
		return Obs{}, ErrInconsistent
	}
	switch entry.s("state") {
	case "ended":
		return Obs{Status: "ended"}, nil
	case "registered":
	default:
		return Obs{}, ErrInconsistent
	}
	now := e.now()
	lease, err := e.JS.Last(ctx, StreamInbox, leaseSubject(row, session, entry.s("generation")))
	if errors.Is(err, natsclient.ErrNotFound) {
		age := now.Sub(f.stored.Time).Seconds()
		if age < 0 || age <= LeaseSeconds {
			return Obs{Status: "UNKNOWN"}, nil
		}
		return Obs{Status: "UNOBSERVED", SinceKnown: true}, nil
	}
	if err != nil {
		return Obs{}, err
	}
	var body Rec
	if decodeJSON(lease.Data, &body) != nil || body.s("generation") != entry.s("generation") {
		return Obs{}, ErrInconsistent
	}
	age := now.Sub(lease.Time).Seconds()
	switch {
	case age < 0:
		return Obs{Status: "UNKNOWN"}, nil
	case age <= LeaseSeconds:
		return Obs{Status: "live"}, nil
	}
	return Obs{Status: "UNOBSERVED", Since: isoformat(lease.Time.Add(LeaseSeconds * time.Second)), SinceKnown: true}, nil
}

// endedFor reports an explicit end covering mail before the next
// registration; a stale lease never counts.
func (e *Engine) endedFor(ctx context.Context, row, session string, msgSeq int64) (Rec, error) {
	f, err := e.record(ctx, sessionSubject(row, session))
	if err != nil || f == nil {
		return nil, err
	}
	entry := f.rec
	if entry.s("row") != row || entry.s("session") != session {
		return nil, ErrInconsistent
	}
	if entry.s("provenance") != "declared" {
		return nil, nil
	}
	switch entry.s("state") {
	case "ended":
		return Rec{"generation": entry["generation"], "reason": entry["reason"], "ended_at": isoformat(f.stored.Time)}, nil
	case "registered":
		if _, ok := entry.n("last_end_seq"); ok {
			until, has := entry.n("last_end_until")
			if !has {
				until = int64(f.stored.Seq)
			}
			if msgSeq < until {
				return Rec{"generation": entry["last_end_generation"], "reason": entry["last_end_reason"], "ended_at": entry["last_end_at"]}, nil
			}
		}
		return nil, nil
	}
	return nil, ErrInconsistent
}

func nilIfEmptyStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func isRequest(kind string) bool { return kind == "request" || kind == "question" }

// checkGeneration fences a resumed invocation: concurrency metadata, never
// authentication.
func checkGeneration(reg Rec, generation string) error {
	if (generation != "" && generation != reg.s("generation")) || (reg.b("generation_required") && generation == "") {
		return refuse("session generation changed; use the current invocation")
	}
	return nil
}

// claimObservation observes a claim's owner without changing it.
func (e *Engine) claimObservation(ctx context.Context, row string, claim *found) (string, error) {
	owner, gen := claim.rec.s("owner_session"), claim.rec.s("owner_generation")
	if claim.rec.s("row") != row || owner == "" || gen == "" {
		return "", ErrInconsistent
	}
	ownerRec, err := e.record(ctx, sessionSubject(row, owner))
	if err != nil {
		return "", err
	}
	if ownerRec == nil {
		return "UNKNOWN", nil
	}
	entry := ownerRec.rec
	if entry.s("row") != row || entry.s("session") != owner || entry.s("provenance") != "declared" {
		return "", ErrInconsistent
	}
	if entry.s("generation") == gen {
		obs, err := e.observation(ctx, row, owner, ownerRec)
		return obs.Status, err
	}
	seq := int64(claim.stored.Seq)
	if b, ok := entry.n("last_unobserved_until"); ok && seq < b {
		return "UNOBSERVED", nil
	}
	b, ok := entry.n("last_end_until")
	if !ok {
		b = int64(ownerRec.stored.Seq)
	}
	if entry.s("last_end_generation") == gen && seq < b {
		return "ended", nil
	}
	return "UNKNOWN", nil
}

func splitDots(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// sessionStatus is a session's observed status, or "unregistered".
func (e *Engine) sessionStatus(ctx context.Context, row, session string) (string, error) {
	f, err := e.record(ctx, sessionSubject(row, session))
	if err != nil {
		return "", err
	}
	if f == nil {
		return "unregistered", nil
	}
	obs, err := e.observation(ctx, row, session, f)
	return obs.Status, err
}

// deliveryState reports who claimed a direct request, its target session's
// status, and whether it fell to row triage.
func (e *Engine) deliveryState(ctx context.Context, id int64, m Msg) (map[string]any, error) {
	target := m.str("to")
	state := map[string]any{"claimed_by": nil, "fell_back_to": nil}
	claim, err := e.record(ctx, claimSubject(id))
	if err != nil {
		return nil, err
	}
	if claim != nil && claim.rec.s("owner_session") != "" {
		state["claimed_by"] = target + "/" + claim.rec.s("owner_session")
	}
	if ts := m.str("to_session"); ts != "" {
		status, err := e.sessionStatus(ctx, target, ts)
		if err != nil {
			status = "UNKNOWN"
		}
		state["target_session"] = status
		if fb, err := e.record(ctx, fallbackSubject(id)); err == nil && fb != nil {
			state["fell_back_to"] = "row triage"
		}
	}
	return state, nil
}

// undelivered is true while nobody has the request.
func (e *Engine) undelivered(ctx context.Context, id int64, m Msg) (bool, error) {
	s, err := e.deliveryState(ctx, id, m)
	if err != nil {
		return false, err
	}
	ts, _ := s["target_session"].(string)
	return s["claimed_by"] == nil && (ts == "UNOBSERVED" || ts == "ended" || ts == "unregistered"), nil
}
