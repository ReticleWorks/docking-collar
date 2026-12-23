// Package redact keeps declared service values in process memory only.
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

	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

const maxBytes = 16 << 20

var ErrUnsafe = errors.New("response withheld: sanitization unavailable")

// No exported fields, inventory accessor or serialization of released values.
type Registry struct {
	values []string
	shared *serviceTokens
	// catalog keeps JSON Schema property names (a "page_token" or "token"
	// argument) intact. Values are still redacted. Only server-built tool
	// catalogs use it; see CleanCatalog.
	catalog bool
}

type serviceTokens struct {
	sync.RWMutex
	values []string
}

// RegisterServiceToken accepts only trusted adapter releases, never input from
// callers. Register before using a minted token. A failed registration must
// abort the operation. In-flight request views see releases at disclosure.
func (r *Registry) RegisterServiceToken(value string) error {
	if r == nil || r.shared == nil || value == "" || len(value) > 1<<20 {
		return ErrUnsafe
	}
	added := []string{value}
	raw := strings.TrimSpace(value)
	if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
		var doc any
		if json.Unmarshal([]byte(raw), &doc) != nil {
			return ErrUnsafe
		}
		var collect func(any, int) error
		collect = func(v any, depth int) error {
			if depth > 40 || len(added) > 4096 {
				return ErrUnsafe
			}
			switch x := v.(type) {
			case string:
				if x != "" {
					added = append(added, x)
				}
			case map[string]any:
				for _, item := range x {
					if err := collect(item, depth+1); err != nil {
						return err
					}
				}
			case []any:
				for _, item := range x {
					if err := collect(item, depth+1); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := collect(doc, 0); err != nil {
			return err
		}
	}
	return r.registerValues(added)
}

// RegisterOpaqueSecret registers value as one opaque literal secret. Unlike
// RegisterServiceToken it never parses value as JSON, so a valid secret
// starting with "{" or "[" registers literally instead of aborting startup.
// The length, count and total-size safety checks are identical.
func (r *Registry) RegisterOpaqueSecret(value string) error {
	if r == nil || r.shared == nil || value == "" || len(value) > 1<<20 {
		return ErrUnsafe
	}
	return r.registerValues([]string{value})
}

func (r *Registry) registerValues(added []string) error {
	t := r.shared
	t.Lock()
	defer t.Unlock()
	next := append(slices.Clone(t.values), added...)
	slices.Sort(next)
	next = slices.Compact(next)
	size := 0
	for _, v := range next {
		size += len(v)
	}
	if len(next) > 4096 || size > 4<<20 {
		return ErrUnsafe
	}
	t.values = next
	return nil
}

func (Registry) String() string               { return "[redacted]" }
func (Registry) GoString() string             { return "[redacted]" }
func (Registry) MarshalJSON() ([]byte, error) { return nil, ErrUnsafe }

var (
	credentials = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[^\s"',;<>\\]+|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|\b(?:gh[pousr]_|github_pat_|xox[baprs]-)[A-Za-z0-9_-]{6,}|(?-i:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:glpat-|whsec_|hv[sb]\.[A-Za-z0-9._-]{8,})[A-Za-z0-9._+=-]{8,}|\bnpm_[A-Za-z0-9]{36,}\b|\bpypi-AgEI[A-Za-z0-9_-]{50,}|\bs\.[A-Za-z0-9]{24,}\b|\b(?:AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{10,}|AGE-SECRET-KEY-1[A-Z0-9]{20,})\b|\b[a-z]+://[A-Za-z0-9._:/+=-]{4,})`)
	// Require a complete key-shaped token. URL slugs often start with
	// "sk-" or contain it after a hyphen, followed by hyphenated words.
	skToken   = regexp.MustCompile(`(?i)\bsk-[A-Za-z0-9_-]{16,}`)
	skNamed   = regexp.MustCompile(`(?i)^sk-(?:ant-(?:api[0-9]{2}-|admin[0-9]*-)?|admin-|none-|proj-|svcacct-|bf-|or-v[0-9]+-|live-|test-)[A-Za-z0-9_-]{16,}$`)
	skAlnum   = regexp.MustCompile(`(?i)^sk-[A-Za-z0-9]{20,}$`)
	sensitive = regexp.MustCompile(`(?i)^(?:.*[_-])?(?:token|password|passwd|secret|authorization|api[_-]?key|cookie|private[_-]?key)$`)
	pair      = regexp.MustCompile(`(?i)\b(?:[a-z0-9]+[_-])*(?:token|password|passwd|secret|api[_-]?key|cookie)\b[\\"' ]*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;}]+)`)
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

func (r *Registry) text(s string) (string, error) {
	for range 2 {
		s = RedactText(s, r.values)
		s = skToken.ReplaceAllStringFunc(s, redactSKKey)
		s = credentials.ReplaceAllString(s, "[redacted]")
		s = pair.ReplaceAllString(s, "[redacted]")
		if len(s) > maxBytes {
			return "", ErrUnsafe
		}
	}
	for _, value := range r.values {
		if value != "" && strings.Contains(s, value) {
			return "", ErrUnsafe
		}
	}
	return s, nil
}

// Clean normalizes typed slices, RawMessage and structs into JSON values. Any
// limit or key collision withholds the entire result, never an unsafe suffix.
func (r *Registry) Clean(value any) (any, error) {
	if r.shared != nil {
		r.shared.RLock()
		all := append(slices.Clone(r.values), r.shared.values...)
		r.shared.RUnlock()
		slices.SortFunc(all, func(a, b string) int { return len(b) - len(a) })
		r = &Registry{values: all, catalog: r.catalog}
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxBytes {
		return nil, ErrUnsafe
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return nil, ErrUnsafe
	}
	budget := 200000
	out, err := r.walk(v, 0, &budget, false)
	if err != nil {
		return nil, ErrUnsafe
	}
	data, err := json.Marshal(out)
	if err != nil || len(data) > maxBytes {
		return nil, ErrUnsafe
	}
	return out, nil
}

func (r *Registry) walk(v any, depth int, budget *int, schemaProperties bool) (any, error) {
	*budget--
	if depth > 40 || *budget < 0 {
		return nil, ErrUnsafe
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for name, child := range x {
			key, err := r.text(name)
			if err != nil {
				return nil, err
			}
			if _, exists := out[key]; exists {
				return nil, ErrUnsafe
			}
			if !schemaProperties && sensitive.MatchString(name) {
				child = "[redacted]"
			}
			_, object := child.(map[string]any)
			out[key], err = r.walk(child, depth+1, budget, r.catalog && name == "properties" && object)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, child := range x {
			clean, err := r.walk(child, depth+1, budget, false)
			if err != nil {
				return nil, err
			}
			out[i] = clean
		}
		return out, nil
	case string:
		// MCP duplicates a structured result as framed JSON text. Decode that
		// copy too, so JSON escaping cannot hide a literal or sensitive field.
		marker, _, _ := strings.Cut(x, "\n")
		payload, framed := envelope.UnwrapText(x, marker)
		if !framed {
			payload = x
		}
		trimmed := strings.TrimSpace(payload)
		if len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
			var child any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&child) != nil {
				return nil, ErrUnsafe
			}
			cleaned, err := r.walk(child, depth+1, budget, false)
			if err != nil {
				return nil, err
			}
			if !reflect.DeepEqual(child, cleaned) {
				data, err := json.Marshal(cleaned)
				if err != nil || len(data) > maxBytes {
					return nil, ErrUnsafe
				}
				if framed {
					return marker + "\n" + string(data) + x[len(marker)+1+len(payload):], nil
				}
				return string(data), nil
			}
		}
		return r.text(x)
	case json.Number:
		clean, err := r.text(x.String())
		if err != nil {
			return nil, err
		}
		if clean != x.String() {
			return clean, nil
		}
	}
	return v, nil
}
