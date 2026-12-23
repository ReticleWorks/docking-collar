// Package collar assembles the standalone Connector from shared Go packages.
package collar

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/remotemcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/tracks"
)

const configLimit = 1 << 20

type Config struct {
	Policy       string       `json:"policy"`
	BearerFile   string       `json:"bearer_file"`
	AuditDir     string       `json:"audit_dir"`
	ViewerURL    string       `json:"viewer_url,omitempty"`
	Origins      []string     `json:"allowed_origins,omitempty"`
	Tracks       []Track      `json:"tracks"`
	HTTPServices []string     `json:"http_services"`
	MCPServices  []MCPService `json:"mcp_services"`
	Messaging    Messaging    `json:"messaging"`
}

type Track struct {
	tracks.TrackConfig
	AuditDir string `json:"audit_dir,omitempty"`
}

func (c Config) trackDefinitions() []tracks.TrackConfig {
	definitions := make([]tracks.TrackConfig, 0, len(c.Tracks))
	for _, track := range c.Tracks {
		definitions = append(definitions, track.TrackConfig)
	}
	return definitions
}

type Messaging struct {
	URL         string `json:"nats_url,omitempty"`
	User        string `json:"user,omitempty"`
	PasswordRef string `json:"password_ref,omitempty"`
	Provision   bool   `json:"provision,omitempty"`
}

type MCPService struct {
	Name     string                    `json:"name"`
	URL      string                    `json:"url"`
	TokenRef string                    `json:"token_ref,omitempty"`
	Tools    map[string]remotemcp.Rule `json:"tools"`
}

func loadConfig(file string) (Config, error) {
	var config Config
	if err := decodeFile(file, &config); err != nil {
		return Config{}, errors.New("invalid collar configuration")
	}
	if config.Policy == "" || config.AuditDir == "" {
		return Config{}, errors.New("collar configuration requires policy and audit paths")
	}
	base, err := filepath.Abs(filepath.Dir(file))
	if err != nil {
		return Config{}, errors.New("configuration directory unavailable")
	}
	config.Policy = resolvePath(base, config.Policy)
	config.BearerFile = resolvePath(base, config.BearerFile)
	config.AuditDir = resolvePath(base, config.AuditDir)
	for i := range config.Tracks {
		track := &config.Tracks[i]
		track.Root = resolvePath(base, track.Root)
		track.AuditDir = resolvePath(base, track.AuditDir)
		if track.AuditDir == "" {
			track.AuditDir = config.AuditDir
		}
	}
	for i, service := range config.HTTPServices {
		config.HTTPServices[i] = resolvePath(base, service)
	}
	return config, nil
}

func resolvePath(base, value string) string {
	if value == "" || filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(base, value)
}

func decodeFile(path string, value any) error {
	raw, err := readConfigFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("configuration must contain one JSON value")
	}
	return nil
}

func readConfigFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > configLimit {
		return nil, errors.New("configuration must be a regular file below the size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(f, configLimit+1))
	if err != nil || len(raw) > configLimit {
		return nil, errors.New("configuration unreadable or larger than the maximum")
	}
	return raw, nil
}

func initialize(directory string) error {
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("cannot create a new collar directory")
	}
	for _, name := range []string{"workspace", "documents", "state", "keys"} {
		if err := os.Mkdir(filepath.Join(directory, name), 0700); err != nil {
			return errors.New("cannot create collar directories")
		}
	}
	keys := make(map[string]authority.Key)
	for _, name := range []string{"writer", "reader"} {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return errors.New("cannot generate a local bearer")
		}
		value := base64.RawURLEncoding.EncodeToString(random[:])
		digest := sha256.Sum256([]byte(value))
		keys[name] = authority.Key{Client: name, SHA256: hex.EncodeToString(digest[:]), Network: "public"}
		if err := writeNew(filepath.Join(directory, "keys", name+".token"), []byte(value+"\n"), 0600); err != nil {
			return errors.New("cannot save a local bearer")
		}
	}
	policy := map[string]any{
		"agents": map[string]any{
			"writer": map[string]any{"type": "console", "tracks": []string{"workspace", "documents"}, "writes": []string{"workspace"}},
			"reader": map[string]any{"type": "console", "tracks": []string{"documents"}},
		},
		"keys": keys,
	}
	if err := writeJSON(filepath.Join(directory, "policy.json"), policy); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(directory, "documents", "welcome.txt"), []byte("Docking Collar is serving this local document.\n"), 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(directory, "collar.json"), Config{
		Policy: "policy.json", BearerFile: "keys/writer.token", AuditDir: "state",
		Tracks: []Track{
			{TrackConfig: tracks.TrackConfig{Name: "workspace", Root: "workspace"}},
			{TrackConfig: tracks.TrackConfig{Name: "documents", Root: "documents", ReadOnly: true}},
		},
		HTTPServices: []string{}, MCPServices: []MCPService{},
	})
}

func writeJSON(path string, data any) error {
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(path, append(raw, '\n'), 0600)
}

func writeNew(path string, content []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	return errors.Join(err, f.Close())
}
