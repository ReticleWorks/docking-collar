// Package authority loads the local access policy, authenticates bearers against
// it and answers what each agent may do.
package authority

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	ErrRefused = errors.New("bearer not admitted")
	ErrPolicy  = errors.New("invalid collar access policy")
)

// CapabilitiesTool stays callable under a tools allowlist, so a restricted
// agent can still discover its own grants. A deny entry still removes it.
const CapabilitiesTool = "connector_capabilities"

const policyLimit = 2 << 20

var serviceGrant = regexp.MustCompile("^[a-z][a-z0-9_-]{0,127}(/[a-z][a-z0-9_-]{0,127})?$")

// Row is one agent's grants. Every omitted field grants nothing, except Tools:
// omitting it leaves the other grants unfiltered.
type Row struct {
	Type          string                  `json:"type"`
	Revoked       bool                    `json:"revoked"`
	From          string                  `json:"from"`
	Until         string                  `json:"until"`
	Tools         []string                `json:"tools"`
	Tracks        []string                `json:"tracks"`
	Writes        []WriteGrant            `json:"writes"`
	PathPrefixes  map[string]folderPrefix `json:"path_prefixes"`
	ExcludePaths  []string                `json:"exclude_paths"`
	Services      []string                `json:"services"`
	ServiceWrites []string                `json:"service_writes"`
	Messages      bool                    `json:"messages"`
	MessagesAdmin bool                    `json:"messages_admin"`
}

// WriteGrant is a folder, or a path inside one, that an agent may change.
type WriteGrant struct {
	Path  string `json:"path"`
	Until string `json:"until,omitempty"`
}

// UnmarshalJSON accepts "folder/path" or {"path": "folder/path", "until": "2026-12-31"}.
func (g *WriteGrant) UnmarshalJSON(data []byte) error {
	var ref, until string
	if len(data) > 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &ref); err != nil {
			return err
		}
	} else {
		var fields struct {
			Path  string `json:"path"`
			Until string `json:"until"`
		}
		if err := strictDecode(data, &fields); err != nil {
			return err
		}
		ref, until = fields.Path, fields.Until
	}
	trimmed := strings.TrimRight(ref, "/")
	folder, rel, _ := strings.Cut(trimmed, "/")
	if !ValidFolderName(folder) || strings.HasPrefix(rel, "/") || slices.Contains(strings.Split(rel, "/"), "..") || !printable(trimmed) {
		return fmt.Errorf("writes entry %q must be a folder name or a path inside one", ref)
	}
	if !validDate(until) {
		return fmt.Errorf("writes entry %q: until must be a YYYY-MM-DD date", ref)
	}
	if clean := path.Clean(rel); clean != "." {
		folder += "/" + clean
	}
	*g = WriteGrant{Path: folder, Until: until}
	return nil
}

// Key binds one bearer, stored only as its SHA-256 digest, to an agent.
type Key struct {
	Client  string `json:"agent"`
	SHA256  string `json:"sha256"`
	Network string `json:"network"`
	Revoked bool   `json:"revoked"`
	From    string `json:"from"`
	Until   string `json:"until"`
	digest  []byte
}

// The networks a key is accepted from. A loopback key works only over stdio or
// a direct connection from the same machine, never through a proxy.
const (
	NetworkLoopback = "loopback"
	NetworkPublic   = "public"
)

type Policy struct {
	// Revision identifies the exact policy bytes in force.
	Revision string `json:"-"`

	Rows    map[string]Row      `json:"agents"`
	Keys    map[string]Key      `json:"keys"`
	Aliases map[string]string   `json:"aliases"`
	Deny    map[string][]string `json:"deny"`
}

type Principal struct {
	Identity string
	Row      Row
	KeyID    string
}

func (p Principal) CanRead(folder string) bool { return slices.Contains(p.Row.Tracks, folder) }

// CanWriteService reports an explicit grant to change data through a service
// operation. Listing the service alone never allows a write, and granting every
// write of a service never covers a destructive operation: name it exactly.
func (p Principal) CanWriteService(service, operation string, destructive bool) bool {
	return slices.Contains(p.Row.Services, service) &&
		(slices.Contains(p.Row.ServiceWrites, service+"/"+operation) ||
			!destructive && slices.Contains(p.Row.ServiceWrites, service))
}

// LiveWrites lists the write grants that have not expired.
func (p Principal) LiveWrites() []string {
	var paths []string
	for _, grant := range p.Row.Writes {
		if grant.Until == "" || grant.Until >= today() {
			paths = append(paths, grant.Path)
		}
	}
	return paths
}

func today() string { return time.Now().UTC().Format(time.DateOnly) }

func active(revoked bool, from, until string) bool {
	now := today()
	return !revoked && from <= now && (until == "" || until >= now)
}

// ActivePrincipal resolves an agent already authenticated by its bearer.
// Callers must never supply an unverified identity.
func (p *Policy) ActivePrincipal(identity, keyID string) (Principal, error) {
	row, ok := p.Rows[identity]
	if !ok || !active(row.Revoked, row.From, row.Until) {
		return Principal{}, ErrRefused
	}
	return Principal{Identity: identity, Row: row, KeyID: keyID}, nil
}

// AllowsOperation applies the policy's deny lists and the agent's tools
// allowlist. It is a ceiling: the tool must also check its own grant.
func (p *Policy) AllowsOperation(who Principal, operation string) bool {
	return !slices.Contains(p.Deny["*"], operation) && !slices.Contains(p.Deny[who.Identity], operation) &&
		(who.Row.Tools == nil || slices.Contains(who.Row.Tools, operation) || operation == CapabilitiesTool)
}

// HasPublicKey reports whether any active key works from another computer.
func (p *Policy) HasPublicKey() bool {
	for _, key := range p.Keys {
		if _, err := p.ActivePrincipal(key.Client, ""); err == nil && key.Network == NetworkPublic && active(key.Revoked, key.From, key.Until) {
			return true
		}
	}
	return false
}

// Authenticate matches a bearer to an active key and agent.
func (p *Policy) Authenticate(token string, loopback bool) (Principal, error) {
	if token == "" || len(token) > 8192 || strings.ContainsAny(token, " \t\r\n,") {
		return Principal{}, ErrRefused
	}
	digest := sha256.Sum256([]byte(token))
	for _, key := range p.Keys {
		if subtle.ConstantTimeCompare(digest[:], key.digest) != 1 {
			continue
		}
		if !active(key.Revoked, key.From, key.Until) || key.Network == NetworkLoopback && !loopback {
			return Principal{}, ErrRefused
		}
		return p.ActivePrincipal(key.Client, hex.EncodeToString(key.digest[:6]))
	}
	return Principal{}, ErrRefused
}

// Load reads grants and key digests. The file never holds a bearer value.
func Load(filename string) (*Policy, error) {
	data, err := readPolicy(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	policy, err := parsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	sum := sha1.Sum(data)
	policy.Revision = hex.EncodeToString(sum[:])
	return policy, nil
}

func readPolicy(filename string) ([]byte, error) {
	file, err := openPolicy(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &os.PathError{Op: "read", Path: filename, Err: errors.New("not a regular file")}
	}
	data, err := io.ReadAll(io.LimitReader(file, policyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > policyLimit {
		return nil, &os.PathError{Op: "read", Path: filename, Err: errors.New("larger than 2 MiB")}
	}
	return data, nil
}

func parsePolicy(data []byte) (*Policy, error) {
	if err := uniqueFields(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return nil, err
	}
	var p Policy
	if err := strictDecode(data, &p); err != nil {
		return nil, err
	}
	if len(p.Rows) == 0 || len(p.Keys) == 0 {
		return nil, errors.New("agents and keys must each have at least one entry")
	}
	for name, row := range p.Rows {
		if name == "" || name == "*" {
			return nil, fmt.Errorf("agent name %q is reserved", name)
		}
		if err := row.validate(); err != nil {
			return nil, fmt.Errorf("agent %q: %w", name, err)
		}
	}
	for alias, name := range p.Aliases {
		if _, taken := p.Rows[alias]; taken || alias == "" {
			return nil, fmt.Errorf("alias %q is empty or already an agent name", alias)
		}
		if _, ok := p.Rows[name]; !ok {
			return nil, fmt.Errorf("alias %q names unknown agent %q", alias, name)
		}
	}
	for name := range p.Deny {
		if _, ok := p.Rows[name]; !ok && name != "*" {
			return nil, fmt.Errorf("deny names unknown agent %q", name)
		}
	}
	seen := make(map[string]string)
	for label, key := range p.Keys {
		if key.Client == "" {
			key.Client = label
		}
		if name, ok := p.Aliases[key.Client]; ok {
			key.Client = name
		}
		if _, ok := p.Rows[key.Client]; !ok {
			return nil, fmt.Errorf("key %q names unknown agent %q", label, key.Client)
		}
		digest, err := hex.DecodeString(key.SHA256)
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("key %q: sha256 must be the 64-character hexadecimal digest of the bearer", label)
		}
		if key.Network != NetworkLoopback && key.Network != NetworkPublic {
			return nil, fmt.Errorf("key %q: network must be %q or %q", label, NetworkLoopback, NetworkPublic)
		}
		if err := validPeriod(key.From, key.Until); err != nil {
			return nil, fmt.Errorf("key %q: %w", label, err)
		}
		if other, ok := seen[string(digest)]; ok {
			return nil, fmt.Errorf("keys %q and %q have the same sha256", other, label)
		}
		seen[string(digest)] = label
		key.digest = digest
		p.Keys[label] = key
	}
	return &p, nil
}

func (r Row) validate() error {
	if !slices.Contains([]string{"", "agent", "cloud", "console", "system"}, r.Type) {
		return errors.New("type must be agent, cloud, console or system")
	}
	if err := validPeriod(r.From, r.Until); err != nil {
		return err
	}
	for _, folder := range r.Tracks {
		if !ValidFolderName(folder) {
			return fmt.Errorf("tracks entry %q is not a folder name", folder)
		}
	}
	for folder := range r.PathPrefixes {
		if !ValidFolderName(folder) {
			return fmt.Errorf("path_prefixes key %q is not a folder name", folder)
		}
	}
	for _, exclude := range r.ExcludePaths {
		folder, rel, _ := strings.Cut(exclude, "/")
		if !ValidFolderName(folder) || !validScopePath(rel) {
			return fmt.Errorf("exclude_paths entry %q must be a path inside a folder, for example notes/private", exclude)
		}
	}
	for _, grant := range r.ServiceWrites {
		service, _, _ := strings.Cut(grant, "/")
		if !serviceGrant.MatchString(grant) {
			return fmt.Errorf("service_writes entry %q must be SERVICE or SERVICE/OPERATION", grant)
		}
		if !slices.Contains(r.Services, service) {
			return fmt.Errorf("service_writes entry %q needs %q in services", grant, service)
		}
	}
	return nil
}

func validPeriod(from, until string) error {
	if !validDate(from) || !validDate(until) {
		return errors.New("from and until must be YYYY-MM-DD dates")
	}
	if until != "" && from > until {
		return errors.New("from is later than until")
	}
	return nil
}

func validDate(value string) bool {
	_, err := time.Parse(time.DateOnly, value)
	return value == "" || err == nil
}

func strictDecode(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("the file must contain one JSON object")
	}
	return nil
}

// uniqueFields rejects duplicate and case-folded names, which encoding/json
// would otherwise accept and silently merge.
func uniqueFields(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON is nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name := strings.ToLower(fmt.Sprint(key))
			if seen[name] {
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[name] = true
			if err := uniqueFields(dec, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := uniqueFields(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token()
	return err
}
