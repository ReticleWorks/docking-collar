// Package collar assembles the server and the command line.
package collar

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/ReticleWorks/docking-collar/internal/adapters/remotemcp"
	"github.com/ReticleWorks/docking-collar/internal/adapters/specengine"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/tracks"
)

const (
	configLimit = 1 << 20
	// clientLimit is larger, because a client such as Claude Code also keeps its
	// history in its configuration file.
	clientLimit = 16 << 20
)

// Config is collar.json. A relative path starts at the folder of that file.
type Config struct {
	Policy       string       `json:"policy"`
	BearerFile   string       `json:"bearer_file,omitempty"`
	AuditDir     string       `json:"audit_dir"`
	ViewerURL    string       `json:"viewer_url,omitempty"`
	AllowRemote  bool         `json:"allow_remote,omitempty"`
	Hosts        []string     `json:"allowed_hosts,omitempty"`
	Origins      []string     `json:"allowed_origins,omitempty"`
	RedactURLs   bool         `json:"redact_urls,omitempty"`
	Tracks       []Track      `json:"tracks"`
	HTTPServices []string     `json:"http_services"`
	MCPServices  []MCPService `json:"mcp_services"`
	Messaging    Messaging    `json:"messaging,omitzero"`
	Transfers    Transfers    `json:"transfers,omitzero"`
	OAuth        OAuth        `json:"oauth,omitzero"`

	file string
}

// Track is one folder, with an optional receipt store of its own.
type Track struct {
	tracks.TrackConfig
	AuditDir string `json:"audit_dir,omitempty"`
}

type Messaging struct {
	URL         string `json:"nats_url,omitempty"`
	User        string `json:"user,omitempty"`
	PasswordRef string `json:"password_ref,omitempty"`
	Provision   bool   `json:"provision,omitempty"`
}

// Transfers limits the links of the file transfer tools.
type Transfers struct {
	BaseURL    string `json:"base_url,omitempty"`
	MaxSeconds int    `json:"max_seconds,omitempty"`
	MaxBytes   int64  `json:"max_bytes,omitempty"`
}

// OAuth lets web clients that cannot send a bearer of their own log in.
type OAuth struct {
	Enabled           bool     `json:"enabled"`
	Issuer            string   `json:"issuer"`
	ApprovalSecretRef string   `json:"approval_secret_ref"`
	Agents            []string `json:"agents"`
	RedirectURIs      []string `json:"redirect_uris"`
	TokenSeconds      int      `json:"token_seconds,omitempty"`
}

type MCPService struct {
	Name         string                    `json:"name"`
	URL          string                    `json:"url"`
	TokenRef     string                    `json:"token_ref,omitempty"`
	AllowPrivate bool                      `json:"allow_private,omitempty"`
	Tools        map[string]remotemcp.Rule `json:"tools"`
}

func (c Config) folders() []tracks.TrackConfig {
	folders := make([]tracks.TrackConfig, 0, len(c.Tracks))
	for _, track := range c.Tracks {
		folders = append(folders, track.TrackConfig)
	}
	return folders
}

// outside refuses a file that lies in a folder.
func (c Config) outside(files ...string) error {
	for _, file := range files {
		folder, err := tracks.Holding(file, c.folders())
		if err != nil {
			return err
		}
		if folder != "" {
			return fmt.Errorf("%s is inside the folder %q, where an agent could reach it; move it out", file, folder)
		}
	}
	return nil
}

func loadConfig(file string) (Config, error) {
	var config Config
	raw, err := readConfigFile(file, configLimit)
	if errors.Is(err, os.ErrNotExist) {
		return config, fmt.Errorf("%s does not exist; run \"collar init DIRECTORY\" or pass --config FILE", file)
	}
	if err == nil {
		err = decodeConfig(raw, &config)
	}
	if err == nil {
		err = config.validate()
	}
	if err != nil {
		return config, fmt.Errorf("%s: %w", file, err)
	}
	config.file, err = filepath.Abs(file)
	if err != nil {
		return config, err
	}
	base := filepath.Dir(config.file)
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(base, *path)
		}
	}
	resolve(&config.Policy)
	resolve(&config.BearerFile)
	resolve(&config.AuditDir)
	for i := range config.Tracks {
		track := &config.Tracks[i]
		resolve(&track.Root)
		resolve(&track.AuditDir)
		if track.AuditDir == "" {
			track.AuditDir = config.AuditDir
		}
	}
	for i := range config.HTTPServices {
		resolve(&config.HTTPServices[i])
	}
	config.Transfers.MaxSeconds = cmp.Or(config.Transfers.MaxSeconds, defaultTransferSeconds)
	config.Transfers.MaxBytes = cmp.Or(config.Transfers.MaxBytes, defaultTransferBytes)
	config.OAuth.TokenSeconds = cmp.Or(config.OAuth.TokenSeconds, defaultTokenSeconds)
	return config, nil
}

func decodeConfig(raw []byte, config *Config) error {
	if json.Valid(raw) && !specengine.UniqueJSON(raw) {
		return errors.New("a field appears twice")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(config); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("the file must contain one JSON object")
	}
	return nil
}

func (c Config) validate() error {
	if c.Policy == "" || c.AuditDir == "" {
		return errors.New("policy and audit_dir are required")
	}
	if c.Messaging.URL == "" && c.Messaging != (Messaging{}) {
		return errors.New("messaging needs nats_url")
	}
	for _, origin := range c.Origins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || strings.Contains(origin, "*") ||
			origin != u.Scheme+"://"+u.Host {
			return fmt.Errorf("allowed_origins entry %q must be exactly SCHEME://HOST or SCHEME://HOST:PORT", origin)
		}
	}
	for _, host := range c.Hosts {
		u, err := url.Parse("https://" + host)
		_, addressErr := netip.ParseAddr(host)
		if host == "" || addressErr != nil && (err != nil || u.Hostname() != host || strings.Contains(host, "*")) {
			return fmt.Errorf("allowed_hosts entry %q must be a host name or an IP address, without a scheme or a port", host)
		}
	}
	if c.ViewerURL != "" {
		u, err := url.Parse(c.ViewerURL)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
			return errors.New("viewer_url must be an http or https URL")
		}
	}
	if base := c.Transfers.BaseURL; base != "" && !secureURL(base, true) {
		return fmt.Errorf("transfers.base_url %q must be exactly https://HOST or https://HOST:PORT", base)
	}
	if c.Transfers.MaxSeconds < 0 || c.Transfers.MaxSeconds > 86400 {
		return errors.New("transfers.max_seconds must be 1 to 86400")
	}
	if c.Transfers.MaxBytes < 0 || c.Transfers.MaxBytes > maxTransferBytes {
		return fmt.Errorf("transfers.max_bytes must be 1 to %d", maxTransferBytes)
	}
	if c.OAuth.Enabled {
		return c.OAuth.validate(c.Hosts)
	}
	return nil
}

func (o OAuth) validate(hosts []string) error {
	if !secureURL(o.Issuer, true) {
		return fmt.Errorf("oauth.issuer %q must be exactly https://HOST or https://HOST:PORT", o.Issuer)
	}
	issuer, _ := url.Parse(o.Issuer)
	if host := issuer.Hostname(); !authority.IsLoopback(host) && !slices.ContainsFunc(hosts, func(allowed string) bool { return strings.EqualFold(allowed, host) }) {
		return fmt.Errorf("oauth.issuer needs %q in allowed_hosts", host)
	}
	if o.ApprovalSecretRef == "" || len(o.Agents) == 0 {
		return errors.New("oauth needs approval_secret_ref and agents")
	}
	if len(o.RedirectURIs) == 0 || len(o.RedirectURIs) > maxRedirects {
		return fmt.Errorf("oauth.redirect_uris needs 1 to %d entries", maxRedirects)
	}
	for _, uri := range o.RedirectURIs {
		if !secureURL(uri, false) {
			return fmt.Errorf("oauth.redirect_uris entry %q must be a full https URL without a wildcard or a fragment", uri)
		}
	}
	if o.TokenSeconds < 0 || o.TokenSeconds > maxTokenSeconds {
		return fmt.Errorf("oauth.token_seconds must be 1 to %d", maxTokenSeconds)
	}
	return nil
}

// secureURL accepts an https URL, or an http one on this computer. An origin
// has no path and no trailing slash.
func secureURL(raw string, origin bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(raw, "*#") &&
		(u.Scheme == "https" || u.Scheme == "http" && authority.IsLoopback(u.Hostname())) &&
		(!origin || raw == u.Scheme+"://"+u.Host)
}

func readConfigFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, errors.New("the file is a symbolic link; name the file itself")
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("the file must be a regular file of at most %d MiB", limit>>20)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// initialize creates a working folder with two sample agents.
func initialize(directory string) error {
	if err := os.Mkdir(directory, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"workspace", "documents", "state", "keys"} {
		if err := os.Mkdir(filepath.Join(directory, name), 0o700); err != nil {
			return err
		}
	}
	keys := map[string]any{}
	for _, name := range []string{"writer", "reader"} {
		bearer := rand.Text() + rand.Text()
		digest := sha256.Sum256([]byte(bearer))
		keys[name] = map[string]string{"agent": name, "sha256": hex.EncodeToString(digest[:]), "network": authority.NetworkLoopback}
		if err := writeNew(filepath.Join(directory, "keys", name+".token"), []byte(bearer+"\n")); err != nil {
			return err
		}
	}
	policy := map[string]any{
		"agents": map[string]any{
			"writer": map[string]any{"tracks": []string{"workspace", "documents"}, "writes": []string{"workspace"}},
			"reader": map[string]any{"tracks": []string{"documents"}},
		},
		"keys": keys,
	}
	config := Config{
		Policy: "policy.json", BearerFile: "keys/writer.token", AuditDir: "state",
		Tracks: []Track{
			{TrackConfig: tracks.TrackConfig{Name: "workspace", Root: "workspace"}},
			{TrackConfig: tracks.TrackConfig{Name: "documents", Root: "documents", ReadOnly: true}},
		},
		HTTPServices: []string{}, MCPServices: []MCPService{},
	}
	return errors.Join(
		writeNew(filepath.Join(directory, "documents", "welcome.txt"), []byte("Docking Collar is serving this local document.\n")),
		writeJSON(filepath.Join(directory, "policy.json"), policy),
		writeJSON(filepath.Join(directory, "collar.json"), config))
}

func writeJSON(path string, data any) error {
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(path, append(raw, '\n'))
}

func writeNew(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	return errors.Join(err, f.Close())
}
