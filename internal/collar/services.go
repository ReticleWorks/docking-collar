package collar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ReticleWorks/docking-collar/internal/adapters/remotemcp"
	"github.com/ReticleWorks/docking-collar/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
)

// serviceCall carries one tool call through the catalog engine.
type serviceCall struct {
	mcp.NativeCall
	write *write
}

type serviceCallKey struct{}

func serviceCallOf(ctx context.Context) *serviceCall {
	return ctx.Value(serviceCallKey{}).(*serviceCall)
}

// serviceJournal keeps the receipt of the write in the context.
type serviceJournal struct{}

func (serviceJournal) Reserve(ctx context.Context) (bool, error) {
	err := serviceCallOf(ctx).write.reserve(ctx)
	if errors.Is(err, errRepeated) {
		return false, nil
	}
	return err == nil, err
}

func (serviceJournal) Finish(ctx context.Context, outcome audit.Outcome) error {
	return serviceCallOf(ctx).write.finish(ctx, outcome)
}

func serviceGrant(p authority.Principal, service string, route specengine.RouteSpec) error {
	if !slices.Contains(p.Row.Services, service) {
		return deny("Agent %q may not use the service %q. The policy would need %q in its services.", p.Identity, service, service)
	}
	if route.Effect == specengine.Read || p.CanWriteService(service, route.Operation, route.Effect == specengine.Destructive) {
		return nil
	}
	return deny("Agent %q may not run the %s operation %q. The policy would need %q in its service_writes.",
		p.Identity, route.Effect, route.Operation, service+"/"+route.Operation)
}

func (a *application) registerHTTPServices(context.Context) error {
	var catalogs []specengine.Catalog
	writes := false
	for _, file := range a.config.HTTPServices {
		raw, err := readConfigFile(file, configLimit)
		if err != nil {
			return fmt.Errorf("http_services: %s: %w", file, err)
		}
		catalog, err := specengine.DecodeCatalog(raw)
		if err != nil {
			return fmt.Errorf("http_services: %s: %w", file, err)
		}
		if credential := catalog.Provider.Credential; credential != nil {
			if err := a.config.outside(secretFile(credential.Ref)); err != nil {
				return fmt.Errorf("http_services: %s: %w", file, err)
			}
		}
		for _, route := range catalog.Routes {
			writes = writes || route.Effect != specengine.Read
		}
		catalogs = append(catalogs, catalog)
		a.services = append(a.services, catalog.Provider.ID)
	}
	engine, err := specengine.Compile(catalogs, specengine.Dependencies{
		Authorize: func(ctx context.Context, intent specengine.Intent) error {
			call := serviceCallOf(ctx)
			p, err := call.Reauthenticate()
			if err != nil {
				return err
			}
			return serviceGrant(p, intent.Provider, specengine.RouteSpec{Operation: intent.Operation, Effect: intent.Effect})
		},
		Redact: a.sanitize, ValidRef: a.secrets.ValidRef, Secret: a.credential, Journal: serviceJournal{},
	})
	if err != nil {
		return fmt.Errorf("http_services: %w", err)
	}
	var journal *audit.Local
	if writes {
		if journal, err = a.journal(a.config.AuditDir); err != nil {
			return err
		}
	}
	for _, name := range engine.Names() {
		service, route := engine.Route(name)
		readOnly := route.Effect == specengine.Read
		schema, err := serviceSchema(route)
		if err != nil {
			return fmt.Errorf("route %q: %w", name, err)
		}
		if err := a.server.Register(mcp.NativeTool{
			Name: name, Family: mcp.Services, Description: route.Description, InputSchema: schema, Profiles: route.Profiles,
			Unlisted:    name != route.Name,
			AuthorizeAs: func(json.RawMessage) string { return route.Name },
			Annotations: mcp.Annotations{ReadOnly: readOnly, Idempotent: readOnly, Destructive: route.MayReplace(), OpenWorld: true},
			Allow:       func(p authority.Principal) bool { return serviceGrant(p, service, route) == nil },
			Denied: func(_ context.Context, call mcp.NativeCall) string {
				if !readOnly {
					a.denied(call, journal, route.Name)
				}
				return errorText(serviceGrant(call.Principal, service, route))
			},
			Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
				return a.runService(ctx, engine, journal, name, route, call)
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func serviceSchema(route specengine.RouteSpec) (json.RawMessage, error) {
	raw, err := json.Marshal(route.Schema)
	if err != nil || route.Effect == specengine.Read {
		return raw, err
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, err
	}
	properties, _ := schema["properties"].(map[string]any)
	if properties == nil {
		properties = map[string]any{}
	}
	properties["operation_id"] = operationID
	schema["properties"] = properties
	return json.Marshal(schema)
}

func (a *application) runService(ctx context.Context, engine *specengine.Engine, journal *audit.Local, name string, route specengine.RouteSpec, call mcp.NativeCall) mcp.NativeResult {
	current := &serviceCall{NativeCall: call}
	id, args := call.ActionID, call.Arguments
	if route.Effect != specengine.Read {
		w, rest, err := a.newWrite(call, journal, route.Name)
		if err != nil {
			return invalid(id, err)
		}
		current.write, id, args = w, w.receipt.ID, rest
	}
	value, err := engine.Invoke(context.WithValue(ctx, serviceCallKey{}, current), name, args)
	if err == nil {
		if current.write != nil {
			return mcp.NativeResult{Value: map[string]any{"action_id": id, "result": value}, External: true, ResultTool: route.Name}
		}
		return mcp.NativeResult{Value: value, External: true, ResultTool: route.Name}
	}
	if current.write == nil {
		return readFailure(id, err)
	}
	if errors.Is(err, specengine.ErrUnknown) {
		return unknown(id)
	}
	if result, settled := current.write.settle(ctx, call); settled {
		return result
	}
	var status *specengine.StatusError
	if errors.As(err, &status) {
		return problem(id, "SERVICE_REFUSED", envelope.Unknown, false,
			fmt.Sprintf("The service rejected the request with HTTP status %d. It reported no change.", status.Status))
	}
	if errors.Is(err, specengine.ErrDenied) {
		a.denied(call, journal, route.Name)
		return refused(call.ActionID, "The grant changed during the call.")
	}
	return localFailure(id, err)
}

// localFailure explains an error that came before any request.
func localFailure(id string, err error) mcp.NativeResult {
	switch {
	case errors.Is(err, specengine.ErrInput):
		return refused(id, "Invalid arguments. Check the tool input schema.")
	case errors.Is(err, specengine.ErrCredential):
		return refused(id, "The credential of this service is not available. Its env: variable or file: must be set where the server runs.")
	case errors.Is(err, specengine.ErrRate):
		return problem(id, "CALL_RETRY", envelope.NotDispatched, true, "The requests_per_minute limit of this service is used up. Try again in a minute.")
	case errors.Is(err, specengine.ErrDenied):
		return refused(id, "The grant changed during the call.")
	}
	return refused(id, "The request could not be sent.")
}

func readFailure(id string, err error) mcp.NativeResult {
	message := "The service could not be reached, or its reply was withheld. Check the service and its catalog entry."
	var status *specengine.StatusError
	switch {
	case errors.As(err, &status):
		message = fmt.Sprintf("The service replied with HTTP status %d.", status.Status)
	case !errors.Is(err, specengine.ErrUpstream) && !errors.Is(err, specengine.ErrUnknown) && !errors.Is(err, context.DeadlineExceeded):
		return localFailure(id, err)
	}
	return problem(id, "UPSTREAM_READ_FAILED", envelope.Unknown, true, message)
}

func (a *application) registerMCPServices(context.Context) error {
	for _, config := range a.config.MCPServices {
		if slices.Contains(a.services, config.Name) {
			return fmt.Errorf("two services are named %q", config.Name)
		}
		a.services = append(a.services, config.Name)
		settings := remotemcp.Config{Name: config.Name, URL: config.URL, AllowPrivate: config.AllowPrivate, Tools: config.Tools}
		if config.TokenRef != "" {
			if !a.secrets.ValidRef(config.TokenRef) {
				return fmt.Errorf("mcp_services %q: token_ref must be env:NAME or file:/absolute/path", config.Name)
			}
			settings.Credential = func(ctx context.Context) (string, error) { return a.credential(ctx, config.TokenRef) }
		}
		service, err := remotemcp.New(settings)
		if err != nil {
			return fmt.Errorf("mcp_services %q: %w", config.Name, err)
		}
		grant := func(p authority.Principal) error {
			return serviceGrant(p, config.Name, specengine.RouteSpec{Effect: specengine.Read})
		}
		for tool, rule := range config.Tools {
			if err := a.server.Register(mcp.NativeTool{
				Name: "svc_" + config.Name + "_" + tool, Family: mcp.Services, Description: rule.Description, InputSchema: rule.InputSchema,
				// The remote server controls what its tool can reach.
				Annotations: mcp.Annotations{ReadOnly: true, Idempotent: true, OpenWorld: true},
				Allow:       func(p authority.Principal) bool { return grant(p) == nil },
				Denied:      func(_ context.Context, call mcp.NativeCall) string { return errorText(grant(call.Principal)) },
				Handle: func(ctx context.Context, call mcp.NativeCall) mcp.NativeResult {
					admit := func() error {
						p, err := call.Reauthenticate()
						if err != nil {
							return err
						}
						return grant(p)
					}
					raw, err := service.Call(ctx, tool, call.Arguments, admit)
					if err == nil {
						raw, err = a.sanitize(raw)
						if err != nil {
							err = specengine.ErrUpstream
						}
					}
					if err != nil {
						return readFailure(call.ActionID, err)
					}
					if admit() != nil {
						return refused(call.ActionID, "The grant changed during the call.")
					}
					return mcp.NativeResult{Value: raw, External: true}
				},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func errorText(err error) string {
	if err == nil {
		return "The policy refuses this tool to the agent."
	}
	return err.Error()
}
