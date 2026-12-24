// Package redact removes credentials from what a service returns before an
// agent sees it. Secret values stay in process memory only.
package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	maxBytes  = 16 << 20
	maxSecret = 1 << 20
	maxValues = 4096
)

var ErrUnsafe = errors.New("response withheld: it could not be checked for credentials")

// Registry holds the literal secrets this process uses. It has no way to list
// them.
type Registry struct {
	urls   bool
	mu     sync.RWMutex
	values []string
}

// New returns an empty registry. Credentials are always removed. With urls set,
// every other URL is removed as well.
func New(urls bool) *Registry { return &Registry{urls: urls} }

// Add registers one secret. Call it before the secret is used.
func (r *Registry) Add(secret string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if secret == "" || len(secret) > maxSecret || len(r.values) >= maxValues {
		return ErrUnsafe
	}
	if slices.Contains(r.values, secret) {
		return nil
	}
	// A longer secret goes first, so that one it contains cannot split it.
	next := append(slices.Clone(r.values), secret)
	slices.SortStableFunc(next, func(a, b string) int { return len(b) - len(a) })
	r.values = next
	return nil
}

var (
	credentials = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[^\s"',;<>\\]+|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|\b(?:gh[pousr]_|github_pat_|xox[baprs]-)[A-Za-z0-9_-]{6,}|(?-i:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:glpat-|whsec_|hv[sb]\.[A-Za-z0-9._-]{8,})[A-Za-z0-9._+=-]{8,}|\bnpm_[A-Za-z0-9]{36,}\b|\bpypi-AgEI[A-Za-z0-9_-]{50,}|\bs\.[A-Za-z0-9]{24,}\b|\b(?:AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{10,}|AGE-SECRET-KEY-1[A-Z0-9]{20,})\b)`)
	// Require a complete key-shaped token. URL slugs often start with
	// "sk-" or contain it after a hyphen, followed by hyphenated words.
	skToken   = regexp.MustCompile(`(?i)\bsk-[A-Za-z0-9_-]{16,}`)
	skNamed   = regexp.MustCompile(`(?i)^sk-(?:ant-(?:api[0-9]{2}-|admin[0-9]*-)?|admin-|none-|proj-|svcacct-|bf-|or-v[0-9]+-|live-|test-)[A-Za-z0-9_-]{16,}$`)
	skAlnum   = regexp.MustCompile(`(?i)^sk-[A-Za-z0-9]{20,}$`)
	sensitive = regexp.MustCompile(`(?i)^(?:(?:.*[_-])?(?:token|password|passwd|secret|authorization|api[_-]?key|cookie|private[_-]?key|secret[_-]?access[_-]?key)|(?:access|refresh|id|auth|bearer|session|client)(?:token|secret|key))$`)
	pair      = regexp.MustCompile(`(?i)\b(?:[a-z0-9]+[_-])*(?:(?:access|refresh|id|auth|bearer|session|client)(?:token|secret|key)|token|password|passwd|secret|api[_-]?key|secret[_-]?access[_-]?key|cookie)\b[\\"' ]*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;}]+)`)
	// These parts of a URL grant access on their own, so they go even when
	// other URLs stay: a login, a signature, and a webhook address. A login ends
	// at the last @ before the path, because a password can hold one. The & of
	// a URL can be escaped, as &amp; in HTML or \u0026 in JSON, and so can a /.
	urlLogin     = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*:(?:\\*/){2})[^\s/?#"'<>\\]+@`)
	urlSignature = regexp.MustCompile(`(?i)((?:[?&;]|\\u0026)(?:x-(?:amz|goog)-(?:signature|credential|security-token)|sig|signature)=)[^\s&"'<>\\]+`)
	webhook      = regexp.MustCompile(`(?i)\bhttps:(?:\\*/){2}(?:hooks\.slack(?:-gov)?\.com\\*/(?:services|workflows|triggers)|(?:[a-z]+\.)?discord(?:app)?\.com\\*/api\\*/(?:v[0-9]+\\*/)?webhooks)(?:\\*/[^\s"'<>\\]+)+`)
	anyURL       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*:(?:\\*/){2}[^\s"'<>\\]+(?:\\*/[^\s"'<>\\]+)*`)
)

// redactSKKey redacts a complete sk- token when it is key-shaped: a named key
// prefix, an alphanumeric body, or a body mixing digits and capitals (generic
// keys with - or _). Lowercase hyphenated URL slugs stay readable.
func redactSKKey(token string) string {
	body := token[3:]
	if skNamed.MatchString(token) || skAlnum.MatchString(token) ||
		(strings.ContainsAny(body, "0123456789") && strings.ContainsAny(body, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")) {
		return "[redacted]"
	}
	// A 32+ unhyphenated first segment stays key-shaped even with a
	// separator suffix the checks above miss (sk-<32hex>_backup).
	first := body
	if i := strings.IndexAny(body, "-_"); i >= 0 {
		first = body[:i]
	}
	if len(first) >= 32 {
		return "[redacted]"
	}
	return token
}

// cleaner is one pass with a fixed set of secrets.
type cleaner struct {
	urls   bool
	values []string
	budget int
}

func (c *cleaner) text(s string) (string, error) {
	for range 2 {
		s = redactLiterals(s, c.values)
		if c.urls {
			s = anyURL.ReplaceAllString(s, "[redacted]")
		}
		s = webhook.ReplaceAllString(s, "[redacted]")
		s = urlLogin.ReplaceAllString(s, "${1}[redacted]@")
		s = urlSignature.ReplaceAllString(s, "${1}[redacted]")
		s = skToken.ReplaceAllStringFunc(s, redactSKKey)
		s = credentials.ReplaceAllString(s, "[redacted]")
		s = pair.ReplaceAllString(s, "[redacted]")
		if len(s) > maxBytes {
			return "", ErrUnsafe
		}
	}
	for _, value := range c.values {
		if strings.Contains(s, value) {
			return "", ErrUnsafe
		}
	}
	return s, nil
}

// Clean returns value as plain JSON values without credentials. When a limit is
// reached it withholds the whole result.
func (r *Registry) Clean(value any) (any, error) {
	r.mu.RLock()
	c := cleaner{r.urls, r.values, 200000}
	r.mu.RUnlock()
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxBytes {
		return nil, ErrUnsafe
	}
	v, err := parse(raw)
	if err != nil {
		return nil, ErrUnsafe
	}
	out, err := c.walk(v, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	data, err := json.Marshal(out)
	if err != nil || len(data) > maxBytes {
		return nil, ErrUnsafe
	}
	return out, nil
}

func parse(raw []byte) (v any, err error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	err = decoder.Decode(&v)
	return v, err
}

func (c *cleaner) walk(v any, depth int) (any, error) {
	c.budget--
	if depth > 40 || c.budget < 0 {
		return nil, ErrUnsafe
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for name, child := range x {
			key, err := c.text(name)
			if err != nil {
				return nil, err
			}
			if _, exists := out[key]; exists {
				return nil, ErrUnsafe
			}
			if child != nil && sensitive.MatchString(name) {
				child = "[redacted]"
			}
			if out[key], err = c.walk(child, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, child := range x {
			clean, err := c.walk(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = clean
		}
		return out, nil
	case string:
		// A string can hold JSON. Decode it, so escaping cannot hide a secret.
		trimmed := strings.TrimSpace(x)
		if len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
			child, err := parse([]byte(trimmed))
			if err != nil {
				return nil, ErrUnsafe
			}
			cleaned, err := c.walk(child, depth+1)
			if err != nil {
				return nil, err
			}
			if !reflect.DeepEqual(child, cleaned) {
				data, err := json.Marshal(cleaned)
				if err != nil {
					return nil, ErrUnsafe
				}
				return string(data), nil
			}
		}
		return c.text(x)
	case json.Number:
		clean, err := c.text(x.String())
		if err != nil {
			return nil, err
		}
		if clean != x.String() {
			return clean, nil
		}
	}
	return v, nil
}
