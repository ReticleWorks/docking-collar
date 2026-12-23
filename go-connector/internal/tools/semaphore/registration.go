package semaphore

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/upstream"
)

// Tool is the registration seam for the MCP dispatcher. The dispatcher
// authenticates the principal, enforces profile ceilings and frames results.
type Tool struct {
	Name, Description string
	Schema            json.RawMessage
	OpenWorld         bool
	MarkerKey         string
	Allowed           func(context.Context, authority.Principal) bool
	// UseFallback routes the original MCP request before calling the Go handler.
	// The fallback authenticates and authorizes the original invocation.
	UseFallback       func(json.RawMessage) bool
	FallbackOnFailure bool
	Call              func(context.Context, authority.Principal, json.RawMessage) (any, *upstream.Failure)
}

type Access struct {
	Messages bool
}

type Policy func(context.Context, authority.Principal) (Access, error)

// FilePolicy is the standalone projection of the same effective policy used
// by the front door. It has no separate generation cache or sharing rules.
func FilePolicy(path string) Policy {
	store := authority.Store{Filename: path}
	return func(ctx context.Context, p authority.Principal) (Access, error) {
		policy, err := store.Current()
		if err != nil || ctx.Err() != nil {
			return Access{}, authority.ErrPolicy
		}
		row, ok := policy.Rows[p.Identity]
		if !ok || row.Revoked {
			return Access{}, authority.ErrRefused
		}
		return FromRow(row), nil
	}
}

func FromRow(row authority.Row) Access {
	return Access{Messages: row.Messages}
}

func Define(name, description, schema string, openWorld bool, policy Policy, grant func(Access) bool,
	handler func(context.Context, authority.Principal, Access, json.RawMessage) (any, *upstream.Failure)) Tool {
	return Tool{
		Name: name, Description: description, Schema: json.RawMessage(schema), OpenWorld: openWorld, MarkerKey: "_untrusted",
		Allowed: func(ctx context.Context, principal authority.Principal) bool {
			access, err := policy(ctx, principal)
			return err == nil && grant(access)
		},
		Call: func(ctx context.Context, principal authority.Principal, input json.RawMessage) (any, *upstream.Failure) {
			access, err := policy(ctx, principal)
			if err != nil || !grant(access) {
				return nil, Refuse("Tool is unavailable to this caller.")
			}
			value, failure := handler(ctx, principal, access, input)
			latest, err := policy(ctx, principal)
			if err != nil || !reflect.DeepEqual(access, latest) {
				return nil, &upstream.Failure{Message: "The service grant changed during the read. No upstream data was returned.", Dispatched: true}
			}
			return value, failure
		},
	}
}

func Refuse(message string) *upstream.Failure { return &upstream.Failure{Message: message} }

func Decode(input json.RawMessage, schema string, args any) error {
	var descriptor struct {
		Properties map[string]struct {
			Nullable bool `json:"nullable"`
			Items    *struct {
				Type string `json:"type"`
			} `json:"items"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(input, &fields) != nil || fields == nil || json.Unmarshal([]byte(schema), &descriptor) != nil {
		return errors.New("expected tool arguments object")
	}
	for name, value := range fields {
		property, ok := descriptor.Properties[name]
		if !ok || string(value) == "null" && !property.Nullable {
			return errors.New("unexpected tool argument")
		}
		if property.Items != nil && property.Items.Type == "string" && string(value) != "null" {
			var items []*string
			if json.Unmarshal(value, &items) != nil || slices.Contains(items, nil) {
				return errors.New("expected a list of strings")
			}
		}
	}
	for _, name := range descriptor.Required {
		if _, ok := fields[name]; !ok {
			return errors.New("missing required tool argument")
		}
	}
	return json.Unmarshal(input, args)
}
