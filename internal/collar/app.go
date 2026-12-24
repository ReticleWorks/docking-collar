package collar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
	"github.com/ReticleWorks/docking-collar/internal/redact"
	"github.com/ReticleWorks/docking-collar/internal/secrets/local"
	"github.com/ReticleWorks/docking-collar/internal/tracks"
)

// bearerVariable holds the caller's bearer when no --token-file is given.
const bearerVariable = "COLLAR_BEARER"

type application struct {
	config   Config
	policy   *authority.Store
	server   *mcp.Server
	secrets  local.Source
	redact   *redact.Registry
	log      io.Writer
	openLog  func(string) (*audit.Local, error)
	journals map[string]*audit.Local
	services []string
	cleanup  []func()
}

// open builds the server. openLog decides whether it owns the receipt stores.
func open(ctx context.Context, config Config, openLog func(string) (*audit.Local, error), log io.Writer) (*application, error) {
	app := &application{config: config, policy: authority.NewStore(config.Policy), redact: redact.New(config.RedactURLs),
		log: log, openLog: openLog, journals: map[string]*audit.Local{}}
	if _, err := app.policy.Current(); err != nil {
		return nil, err
	}
	app.server = mcp.New(mcp.Options{Policy: app.policy, Hosts: config.Hosts, Origins: config.Origins, Log: log})
	if err := app.separate(); err != nil {
		return nil, err
	}
	for _, register := range []func(context.Context) error{
		app.registerFiles, app.registerHTTPServices, app.registerMCPServices, app.registerMessaging, app.registerReceipts,
	} {
		if err := register(ctx); err != nil {
			app.close()
			return nil, err
		}
	}
	return app, nil
}

// separate keeps the files that decide what an agent may do out of every folder
// that an agent can read or change.
func (a *application) separate() error {
	folders := a.config.folders()
	for _, track := range a.config.Tracks {
		if err := tracks.ValidateAuditDirectory(track.AuditDir, folders); err != nil {
			return err
		}
	}
	if err := tracks.ValidateAuditDirectory(a.config.AuditDir, folders); err != nil {
		return err
	}
	private := append([]string{a.config.file, a.config.Policy, a.config.BearerFile, secretFile(a.config.Messaging.PasswordRef)}, a.config.HTTPServices...)
	for _, service := range a.config.MCPServices {
		private = append(private, secretFile(service.TokenRef))
	}
	return a.outside(private...)
}

// outside refuses a file that lies in a folder.
func (a *application) outside(files ...string) error {
	for _, file := range files {
		folder, err := tracks.Holding(file, a.config.folders())
		if err != nil {
			return err
		}
		if folder != "" {
			return fmt.Errorf("%s is inside the folder %q, where an agent could reach it; move it out", file, folder)
		}
	}
	return nil
}

// secretFile is the file that a secret reference names, or "".
func secretFile(ref string) string {
	if file, ok := strings.CutPrefix(ref, "file:"); ok {
		return file
	}
	return ""
}

func (a *application) close() {
	for i := len(a.cleanup) - 1; i >= 0; i-- {
		a.cleanup[i]()
	}
}

func (a *application) journal(directory string) (*audit.Local, error) {
	if journal := a.journals[directory]; journal != nil {
		return journal, nil
	}
	journal, err := a.openLog(directory)
	if errors.Is(err, audit.ErrBusy) {
		return nil, fmt.Errorf("%w. Share that server over --http, or give this one its own audit_dir", err)
	}
	if err != nil {
		return nil, err
	}
	a.journals[directory] = journal
	a.cleanup = append(a.cleanup, func() { _ = journal.Close() })
	return journal, nil
}

// credential reads a secret and makes sure that no reply can carry it.
func (a *application) credential(ctx context.Context, ref string) (string, error) {
	value, err := a.secrets.Read(ctx, ref)
	if err != nil {
		return "", err
	}
	return value, a.redact.Add(value)
}

func (a *application) sanitize(raw json.RawMessage) (json.RawMessage, error) {
	clean, err := a.redact.Clean(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(clean)
}

// warnings lists policy grants that this configuration cannot serve.
func (a *application) warnings() []string {
	policy, err := a.policy.Current()
	if err != nil {
		return []string{err.Error()}
	}
	folders := map[string]bool{}
	for _, track := range a.config.Tracks {
		folders[track.Name] = true
	}
	var out []string
	for name, row := range policy.Rows {
		wanted := slices.Clone(row.Tracks)
		for _, grant := range row.Writes {
			folder, _, _ := strings.Cut(grant.Path, "/")
			wanted = append(wanted, folder)
		}
		slices.Sort(wanted)
		for _, folder := range slices.Compact(wanted) {
			if !folders[folder] {
				out = append(out, fmt.Sprintf("the policy gives agent %q the folder %q, which collar.json does not configure", name, folder))
			}
		}
		for _, service := range row.Services {
			if !slices.Contains(a.services, service) {
				out = append(out, fmt.Sprintf("the policy gives agent %q the service %q, which collar.json does not configure", name, service))
			}
		}
		if row.Messages && a.config.Messaging.URL == "" {
			out = append(out, fmt.Sprintf("the policy gives agent %q messages, but collar.json has no messaging.nats_url", name))
		}
	}
	slices.Sort(out)
	return out
}

// decodeArguments reads tool arguments strictly.
func decodeArguments(raw json.RawMessage, into any) error {
	if !specengine.UniqueJSON(raw) {
		return errors.New("the arguments must be one JSON object without repeated fields")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}
