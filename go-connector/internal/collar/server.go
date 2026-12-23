package collar

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/audit"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/mcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/redact"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/secrets/local"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/tracks"
)

type application struct {
	config  Config
	policy  authority.Store
	server  *mcp.Server
	secrets local.Source
	redact  *redact.Registry
	audits  map[string]*audit.Local
	cleanup []func() error
}

func open(ctx context.Context, config Config) (*application, error) {
	registry, err := redact.Load(ctx, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	app := &application{
		config: config, policy: authority.Store{Filename: config.Policy},
		server: mcp.New(config.Policy, config.Origins),
		redact: registry, audits: make(map[string]*audit.Local),
	}
	if _, err := app.policy.Current(); err != nil {
		return nil, errors.New("invalid collar access policy")
	}
	app.server.ServerName = "docking-collar"
	app.server.EnforceLocalPolicy = true
	definitions := config.trackDefinitions()
	if err := tracks.ValidateAuditDirectory(config.AuditDir, definitions); err != nil {
		return nil, err
	}
	for _, track := range config.Tracks {
		if track.AuditDir != config.AuditDir {
			if err := tracks.ValidateAuditDirectory(track.AuditDir, definitions); err != nil {
				return nil, err
			}
		}
	}
	for _, register := range []func() error{
		app.registerFilesystem,
		func() error { return app.registerHTTPServices(ctx) },
		func() error { return app.registerMCPServices(ctx) },
		func() error { return app.registerMessaging(ctx) },
	} {
		if err := register(); err != nil {
			return nil, errors.Join(err, app.close())
		}
	}
	return app, nil
}

func (a *application) close() error {
	var err error
	for i := len(a.cleanup) - 1; i >= 0; i-- {
		err = errors.Join(err, a.cleanup[i]())
	}
	return err
}

func (a *application) auditFor(directory string) (*audit.Local, error) {
	if journal := a.audits[directory]; journal != nil {
		return journal, nil
	}
	journal, err := audit.OpenLocal(directory)
	if err != nil {
		return nil, err
	}
	a.audits[directory] = journal
	a.cleanup = append(a.cleanup, journal.Close)
	return journal, nil
}

func (a *application) stdio(ctx context.Context, in io.Reader, out io.Writer, bearerFile string) error {
	if bearerFile == "" {
		bearerFile = a.config.BearerFile
	}
	bearer, err := a.secrets.Read(ctx, "file:"+bearerFile)
	if err != nil {
		return errors.New("stdio bearer unavailable")
	}
	return a.server.Stdio(ctx, in, out, bearer)
}

func (a *application) admitted(actor, service string) (*authority.Policy, authority.Principal, bool) {
	policy, err := a.policy.Current()
	if err != nil {
		return nil, authority.Principal{}, false
	}
	principal, err := policy.ActivePrincipal(actor, "")
	return policy, principal, err == nil && slices.Contains(principal.Row.Services, service)
}
