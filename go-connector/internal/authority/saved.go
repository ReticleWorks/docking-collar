package authority

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// Snapshot is atomically installed by the trusted policy publisher. Policy
// contains the exact saved effective JSON bytes whose SHA-256 is PolicyDigest.
// Active also fences standby/draining instances. Expiry bounds a stuck publisher.
type Snapshot struct {
	PolicyEpoch  uint64          `json:"policy_epoch"`
	PolicyDigest string          `json:"policy_digest"`
	Policy       json.RawMessage `json:"policy"`
	Active       bool            `json:"active"`
	Expires      time.Time       `json:"expires_at"`
}

func validDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

func strictDecode(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrPolicy
	}
	return nil
}

// encoding/json otherwise accepts duplicate or case-folded names. Require
// unambiguous fields before binding to the typed projection.
func uniqueFields(dec *json.Decoder, depth int) bool {
	if depth > 64 {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return false
			}
			name = strings.ToLower(name)
			if seen[name] || !uniqueFields(dec, depth+1) {
				return false
			}
			seen[name] = true
		}
	case json.Delim('['):
		for dec.More() {
			if !uniqueFields(dec, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = dec.Token()
	return err == nil
}

func loadSnapshot(filename string, floor uint64) (*Policy, error) {
	raw, err := readPolicy(filename)
	var s Snapshot
	if err != nil || !utf8.Valid(raw) || !uniqueFields(json.NewDecoder(bytes.NewReader(raw)), 0) || strictDecode(raw, &s) != nil || s.PolicyEpoch < floor || !s.Active || !time.Now().Before(s.Expires) {
		return nil, ErrPolicy
	}
	sum := sha256.Sum256(s.Policy)
	if hex.EncodeToString(sum[:]) != s.PolicyDigest {
		return nil, ErrPolicy
	}
	p, err := parsePolicy(s.Policy, true)
	if err != nil {
		return nil, err
	}
	p.epoch, p.digest, p.expires = s.PolicyEpoch, s.PolicyDigest, s.Expires
	p.Revision = sha1Hex(s.Policy)
	return p, nil
}
func (p *Policy) current() (*Policy, error) {
	if p.epoch != 0 && !time.Now().Before(p.expires) {
		return nil, ErrPolicy
	}
	return p, nil
}

// Retired grants exist only on the wire. Verify the digest over the original
// bytes first, then drop known historical values before publishing any Row.
// Unknown grant names and malformed values still fail strict decoding.
func decodeSavedPolicy(data []byte, p *Policy) error {
	type savedRow struct {
		Row
		// Descriptive seed metadata survives publication. It grants no rights.
		Account      string `json:"account"`
		Hosting      string `json:"hosting"`
		Surface      string `json:"surface"`
		DisplayName  string `json:"display_name"`
		BrowserLease bool   `json:"browser_lease"`
	}
	wire := struct {
		*Policy
		Rows map[string]savedRow `json:"agents"`
	}{Policy: p}
	if strictDecode(data, &wire) != nil || wire.Rows == nil {
		return ErrPolicy
	}
	p.Rows = make(map[string]Row, len(wire.Rows))
	for name, row := range wire.Rows {
		p.Rows[name] = row.Row
	}
	return nil
}
