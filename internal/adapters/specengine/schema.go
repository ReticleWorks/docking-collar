package specengine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"
)

// Schema is the closed subset of JSON Schema supported by route input specs.
type Schema struct {
	Type                 string            `json:"type,omitempty"`
	Properties           map[string]Schema `json:"properties,omitempty"`
	Required             []string          `json:"required,omitempty"`
	AdditionalProperties json.RawMessage   `json:"additionalProperties,omitempty"`
	MaxProperties        int               `json:"maxProperties,omitempty"`
	Items                *Schema           `json:"items,omitempty"`
	AnyOf                []Schema          `json:"anyOf,omitempty"`
	Enum                 []string          `json:"enum,omitempty"`
	Pattern              string            `json:"pattern,omitempty"`
	MinLength            int               `json:"minLength,omitempty"`
	MaxLength            int               `json:"maxLength,omitempty"`
	MinItems             int               `json:"minItems,omitempty"`
	MaxItems             int               `json:"maxItems,omitempty"`
	Minimum              *float64          `json:"minimum,omitempty"`
	Maximum              *float64          `json:"maximum,omitempty"`
	Default              json.RawMessage   `json:"default,omitempty"`
	pattern              *regexp.Regexp
	additional           *Schema
	opaque               bool
}

// CompileInputSchema validates a closed tool-object schema from trusted
// configuration. The returned schema is safe to reuse across tool calls.
func CompileInputSchema(raw json.RawMessage) (Schema, error) {
	if len(raw) == 0 || len(raw) > 65536 || !UniqueJSON(raw) {
		return Schema{}, ErrInput
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var schema Schema
	if decoder.Decode(&schema) != nil || decoder.Decode(new(any)) != io.EOF || !schema.closedObject() {
		return Schema{}, ErrInput
	}
	if err := schema.compile(); err != nil {
		return Schema{}, err
	}
	return schema, nil
}

// Accepts reports whether decoded arguments match the schema.
func (s Schema) Accepts(value map[string]any) bool { return s.accepts(value) }

func (s Schema) closedObject() bool {
	return s.Type == "object" && string(bytes.TrimSpace(s.AdditionalProperties)) == "false"
}

func (s *Schema) compile() error {
	switch s.Type {
	case "object":
		switch string(bytes.TrimSpace(s.AdditionalProperties)) {
		case "false":
		case "true":
			if s.MaxProperties < 1 || s.MaxProperties > 1000 {
				return errors.New("open object needs a property bound")
			}
			s.opaque = true
		case "":
			return errors.New("object schema must declare its additional properties")
		default:
			if s.MaxProperties < 1 || s.MaxProperties > 1000 {
				return errors.New("object with additional properties needs a property bound")
			}
			decoder := json.NewDecoder(bytes.NewReader(s.AdditionalProperties))
			decoder.DisallowUnknownFields()
			s.additional = new(Schema)
			if decoder.Decode(s.additional) != nil || s.additional.compile() != nil {
				return errors.New("invalid additional property schema")
			}
		}
		for name, child := range s.Properties {
			if err := child.compile(); err != nil {
				return fmt.Errorf("property %q: %w", name, err)
			}
			if name == "" {
				return errors.New("invalid property schema")
			}
			s.Properties[name] = child
		}
		for _, name := range s.Required {
			if _, ok := s.Properties[name]; !ok {
				return errors.New("required property has no schema")
			}
		}
	case "array":
		if s.Items == nil || s.Items.compile() != nil || s.MaxItems < 1 || s.MinItems < 0 || s.MinItems > s.MaxItems {
			return errors.New("array needs bounded items")
		}
	case "string":
		if s.MaxLength < 1 || s.MinLength < 0 || s.MinLength > s.MaxLength {
			return errors.New("string requires maxLength and valid minLength")
		}
		if s.Pattern != "" {
			var err error
			s.pattern, err = regexp.Compile(s.Pattern)
			if err != nil {
				return errors.New("invalid input pattern")
			}
		}
	case "integer", "number":
		if s.Minimum == nil || s.Maximum == nil || *s.Minimum > *s.Maximum {
			return errors.New("number needs range bounds")
		}
	case "boolean", "null":
	case "":
		if len(s.AnyOf) < 2 {
			return errors.New("expected a schema type or union")
		}
		for i := range s.AnyOf {
			if err := s.AnyOf[i].compile(); err != nil {
				return err
			}
		}
	default:
		return errors.New("unknown schema type")
	}
	if len(s.Default) > 0 {
		value, err := DecodeJSON(s.Default)
		if err != nil || !s.accepts(value) {
			return errors.New("default violates its schema")
		}
	}
	return nil
}

func (s Schema) accepts(value any) bool {
	switch s.Type {
	case "object":
		obj, ok := value.(map[string]any)
		if !ok || s.MaxProperties > 0 && len(obj) > s.MaxProperties {
			return false
		}
		for name, item := range obj {
			child, ok := s.Properties[name]
			if !ok {
				if !s.opaque && (s.additional == nil || !s.additional.accepts(item)) {
					return false
				}
			} else if !child.accepts(item) {
				return false
			}
		}
		for _, name := range s.Required {
			if _, ok := obj[name]; !ok {
				return false
			}
		}
		return true
	case "array":
		items, ok := value.([]any)
		if !ok || len(items) < s.MinItems || len(items) > s.MaxItems {
			return false
		}
		for _, item := range items {
			if !s.Items.accepts(item) {
				return false
			}
		}
		return true
	case "string":
		str, ok := value.(string)
		length := utf8.RuneCountInString(str)
		return ok && length >= s.MinLength && length <= s.MaxLength &&
			(len(s.Enum) == 0 || slices.Contains(s.Enum, str)) &&
			(s.pattern == nil || s.pattern.MatchString(str))
	case "integer", "number":
		number, ok := value.(json.Number)
		if !ok {
			return false
		}
		n, err := strconv.ParseFloat(string(number), 64)
		return err == nil && (s.Type == "number" || math.Trunc(n) == n) && n >= *s.Minimum && n <= *s.Maximum
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	default:
		return slices.ContainsFunc(s.AnyOf, func(child Schema) bool { return child.accepts(value) })
	}
}

// DecodeJSON preserves integral identifiers and rejects trailing documents.
func DecodeJSON(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInput
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, ErrInput
	}
	return value, nil
}

// UniqueJSON rejects repeated property names before they can change the
// interpretation of a declaration or tool input between parsers.
func UniqueJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !uniqueValue(d, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func uniqueValue(d *json.Decoder, depth int) bool {
	if depth > 128 {
		return false
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	if token == json.Delim('{') {
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	}
	if token == json.Delim('[') {
		for d.More() {
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	}
	_, delim := token.(json.Delim)
	return !delim
}
