// Package authority authenticates Connector callers and enforces effective grants.
package authority

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"time"
)

var (
	ErrSeatExpired = errors.New("SEAT_EXPIRED")
	ErrRefused     = errors.New("bearer not admitted")
	ErrPolicy      = errors.New("policy unavailable")
)

type Row struct {
	ExcludePaths    []string            `json:"exclude_paths"`
	WorkspacePrefix folderPrefix        `json:"workspace_prefix,omitempty"`
	Revoked         bool                `json:"revoked"`
	From            string              `json:"from"`
	Tools           []string            `json:"tools"`
	Targets         map[string][]string `json:"targets"`

	PolicyProfile string `json:"policy_profile"`
	LogicalRole   string `json:"logical_role"`
	SeatTier      string `json:"seat_tier"`
	ExpiresAt     string `json:"expires_at"`
	cutoff        time.Time
	Type          string       `json:"type"`
	Until         string       `json:"until"`
	Tracks        []string     `json:"tracks"`
	Writes        []writeGrant `json:"writes"`
	TraceCapture  *bool        `json:"trace_capture"`

	Messages         bool     `json:"messages"`
	MessagesAdmin    bool     `json:"messages_admin"`
	MessagesPlatform bool     `json:"messages_platform_publish"`
	Services         []string `json:"services"`
}

type writeGrant struct {
	Path  string
	Until string
}

func (g *writeGrant) UnmarshalJSON(data []byte) error {
	var ref *string
	until := ""
	if len(data) > 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &ref); err != nil {
			return ErrPolicy
		}
	} else {
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil || json.Unmarshal(fields["path"], &ref) != nil {
			return ErrPolicy
		}
		delete(fields, "path")
		if raw, ok := fields["until"]; ok {
			var expiry *string
			if json.Unmarshal(raw, &expiry) != nil || (expiry != nil && (*expiry == "" || !validDate(*expiry))) {
				return ErrPolicy
			}
			if expiry != nil {
				until = *expiry
			}
			delete(fields, "until")
		}
		if len(fields) != 0 {
			return ErrPolicy
		}
	}
	if ref == nil {
		return ErrPolicy
	}
	trimmed := strings.TrimRight(*ref, "/")
	track, rel, _ := strings.Cut(trimmed, "/")
	if track == "" || strings.HasPrefix(rel, "/") || slices.Contains(strings.Split(rel, "/"), "..") ||
		strings.ContainsFunc(trimmed, func(r rune) bool { return r < 32 }) {
		return ErrPolicy
	}
	if clean := path.Clean(rel); clean != "." {
		track += "/" + clean
	}
	*g = writeGrant{Path: track, Until: until}
	return nil
}

func (g writeGrant) active(today string) bool {
	return g.Until == "" || g.Until >= today
}

type Key struct {
	Revoked bool   `json:"revoked"`
	From    string `json:"from"`

	Client  string `json:"agent"`
	SHA256  string `json:"sha256"`
	Network string `json:"network"`
	Until   string `json:"until"`
	digest  []byte
}

type Policy struct {
	SourceDigest string `json:"-"`
	StoreHash    string `json:"-"`
	// Revision identifies the current policy document.
	Revision string              `json:"-"`
	Aliases  map[string]string   `json:"aliases"`
	Sessions map[string]Session  `json:"sessions"`
	Deny     map[string][]string `json:"deny"`
	epoch    uint64
	digest   string
	expires  time.Time

	Rows       map[string]Row  `json:"agents"`
	Keys       map[string]Key  `json:"keys"`
	Protection WriteProtection `json:"write_protection"`
	// Declared is the saved policy's services section: operator-declared
	// remote MCP services ({url, tools, token, oauth, headers, description})
	// that rows granted "services" reach as svc_<name>_<tool>. It is parsed
	// at use by the services adapter; a row grant alone serves nothing.
	Declared json.RawMessage `json:"services,omitempty"`
}

type WriteProtection struct {
	Paths        []string `json:"paths"`
	RootPatterns []string `json:"root_patterns"`
}

type Principal struct {
	Project    string // Project bound by Authorize, if the request selected one.
	Identity   string
	Row        Row
	KeyID      string
	Protection WriteProtection
}

func (p Principal) CanRead(track string) bool {
	return slices.Contains(p.Row.Tracks, track)
}

// ActivePrincipal resolves a row already authenticated by a trusted
// credential verifier. Callers must never supply an unverified identity.
func (p *Policy) ActivePrincipal(identity, keyID string) (Principal, error) {
	row, ok := p.Rows[identity]
	today := time.Now().UTC().Format(time.DateOnly)
	if !ok || row.Revoked || row.From > today || row.Until != "" && row.Until < today {
		return Principal{}, ErrRefused
	}
	if row.expired() {
		return Principal{}, ErrSeatExpired
	}
	return Principal{Identity: identity, Row: row, KeyID: keyID, Protection: p.Protection}, nil
}

// AllowsOperation applies policy ceilings to a native implementation's
// canonical operation. The implementation must also check its actual grant.
func (p *Policy) AllowsOperation(who Principal, profile, operation, target string) bool {
	row := who.Row
	// Restricted callers can still discover their own grants.
	listed := row.Tools == nil || slices.Contains(row.Tools, operation) || operation == "connector_capabilities"
	if slices.Contains(p.Deny["*"], operation) || slices.Contains(p.Deny[who.Identity], operation) ||
		!listed || !PermitsAgent(profile, operation, who.Identity) {
		return false
	}
	if targets, ok := row.Targets[operation]; ok {
		return target != "" && slices.Contains(targets, target)
	}
	return true
}

func (p Principal) LiveWrites() []string {
	var paths []string
	today := time.Now().UTC().Format(time.DateOnly)
	for _, grant := range p.Row.Writes {
		if grant.active(today) {
			paths = append(paths, grant.Path)
		}
	}
	return paths
}

func within(target, grant string) bool {
	return target == grant || strings.HasPrefix(target, grant+"/")
}

// Load reads effective grants and hashes, never bearer values or token files.
// Rereading on admission honors atomically published changes across requests.
func Load(filename string) (*Policy, error) {
	data, err := readPolicy(filename)
	if err != nil {
		return nil, err
	}
	var header struct {
		Version json.RawMessage `json:"version"`
	}
	if json.Unmarshal(data, &header) != nil {
		return nil, ErrPolicy
	}
	if header.Version == nil {
		p, err := parsePolicy(data, false)
		if err == nil {
			p.Revision = sha1Hex(data)
		}
		return p, err
	}
	return nil, ErrPolicy
}

// sha1Hex is a policy revision: 40 lowercase hexadecimal characters.
func sha1Hex(b []byte) string {
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

func readPolicy(filename string) ([]byte, error) {
	file, err := openPolicy(filename)
	if err != nil {
		return nil, ErrPolicy
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrPolicy
	}
	const limit = 2 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return nil, ErrPolicy
	}
	return data, nil
}
func parsePolicy(data []byte, strict bool) (*Policy, error) {
	var p Policy
	var err error
	if strict {
		err = decodeSavedPolicy(data, &p)
	} else {
		if !uniqueFields(json.NewDecoder(bytes.NewReader(data)), 0) {
			return nil, ErrPolicy
		}
		err = strictDecode(data, &p)
	}
	if err != nil || p.Rows == nil || p.Keys == nil {
		return nil, ErrPolicy
	}
	for alias, name := range p.Aliases {
		if _, ok := p.Rows[alias]; ok || alias == "" {
			return nil, ErrPolicy
		}
		if _, ok := p.Rows[name]; !ok {
			return nil, ErrPolicy
		}
	}
	for id, session := range p.Sessions {
		if _, ok := p.Rows[session.Subject]; !ok || !validDigest(id) || session.Generation == 0 || session.Expires.IsZero() || session.Audience == "" || session.KeyID == "" {
			return nil, ErrPolicy
		}
	}
	if strict && len(p.Rows) == 0 {
		return nil, ErrPolicy
	}
	for name, row := range p.Rows {
		if row.Until != "" && row.From > row.Until {
			return nil, ErrPolicy
		}
		if name == "" || !validDate(row.From) || !validDate(row.Until) || !row.validateSeat(name) || !row.validScopes() {
			return nil, ErrPolicy
		}
		p.Rows[name] = row
		switch row.Type {
		case "console", "agent", "cloud", "system":
		default:
			return nil, ErrPolicy
		}
	}
	seen := make(map[[32]byte]bool)
	for registration, key := range p.Keys {
		if key.Client == "" {
			key.Client = registration
		}
		if name, ok := p.Aliases[key.Client]; ok {
			key.Client = name
		}
		key.digest, err = hex.DecodeString(key.SHA256)
		if key.Until != "" && key.From > key.Until || len(key.digest) != sha256.Size || err != nil || registration == "" || !validDate(key.From) || !validDate(key.Until) ||
			(key.Network != "loopback" && key.Network != "public") {
			return nil, ErrPolicy
		}
		if _, ok := p.Rows[key.Client]; !ok || seen[[32]byte(key.digest)] {
			return nil, ErrPolicy
		}
		seen[[32]byte(key.digest)] = true
		p.Keys[registration] = key
	}
	return &p, nil
}

func validDate(value string) bool {
	_, err := time.Parse(time.DateOnly, value)
	return value == "" || err == nil
}

func (p *Policy) Authenticate(token string, loopback bool) (Principal, error) {
	if token == "" || len(token) > 8192 || strings.ContainsAny(token, " \t\r\n,") {
		return Principal{}, ErrRefused
	}
	digest := sha256.Sum256([]byte(token))
	today := time.Now().UTC().Format(time.DateOnly)
	for _, key := range p.Keys {
		if subtle.ConstantTimeCompare(digest[:], key.digest) != 1 {
			continue
		}
		row := p.Rows[key.Client]
		if key.Revoked || row.Revoked || key.From > today || row.From > today || (key.Network == "loopback" && !loopback) ||
			(key.Until != "" && key.Until < today) ||
			(row.Until != "" && row.Until < today) {
			break
		}
		if row.expired() {
			return Principal{}, ErrSeatExpired
		}
		return Principal{Identity: key.Client, Row: row, KeyID: hex.EncodeToString(key.digest[:6]), Protection: p.Protection}, nil
	}
	return Principal{}, ErrRefused
}
