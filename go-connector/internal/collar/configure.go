package collar

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/adapters/specengine"
)

const serverID = "docking_collar"
const startSection = "# BEGIN DOCKING COLLAR\n"
const endSection = "# END DOCKING COLLAR\n"

func configure(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("configure", flag.ContinueOnError)
	flags.SetOutput(out)
	client := flags.String("client", "", "claude, codex, or vscode")
	config := flags.String("config", "collar.json", "Path to collar.json")
	target := flags.String("file", "", "Client configuration file for apply or remove")
	httpURL := flags.String("http", "", "Local MCP URL for HTTP transport")
	preview := flags.Bool("preview", false, "Print the proposed entry")
	apply := flags.Bool("apply", false, "Add the entry to the selected file")
	remove := flags.Bool("remove", false, "Remove an entry matching this configuration")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || !(*preview && !*apply && !*remove || !*preview && *apply != *remove && *target != "") {
		return errors.New("usage: collar configure --client claude|codex|vscode --config FILE [--http URL] --preview or --file CLIENT_CONFIG --apply|--remove")
	}
	absolute, err := filepath.Abs(*config)
	if err != nil {
		return errors.New("cannot resolve the collar configuration path")
	}
	exe, err := os.Executable()
	if err != nil {
		return errors.New("cannot locate the collar executable")
	}
	argv := []string{"serve", "--stdio", "--config", absolute}
	endpoint := ""
	if *httpURL != "" {
		u, err := localHTTP(*httpURL)
		if err != nil {
			return err
		}
		endpoint = u.String()
	}
	key := "mcpServers"
	entry := map[string]any{"command": exe, "args": argv}
	switch *client {
	case "claude":
		if endpoint != "" {
			entry = map[string]any{"type": "http", "url": endpoint, "headers": map[string]string{"Authorization": "Bearer ${COLLAR_BEARER}"}}
		}
	case "vscode":
		key = "servers"
		entry["type"] = "stdio"
		if endpoint != "" {
			entry = map[string]any{"type": "http", "url": endpoint, "headers": map[string]string{"Authorization": "Bearer ${env:COLLAR_BEARER}"}}
		}
	case "codex":
		return configureCodex(out, *target, exe, argv, endpoint, *preview, *remove)
	default:
		return errors.New("unsupported MCP client")
	}
	if *preview {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(map[string]any{key: map[string]any{serverID: entry}})
	}
	if filepath.Ext(*target) != ".json" {
		return errors.New("select a JSON client configuration file")
	}
	return updateConfig(out, *target, *remove, func(raw []byte, exists bool) ([]byte, bool, error) {
		if !exists {
			raw = []byte("{}")
		}
		root, err := configObject(raw)
		if err != nil {
			return nil, false, err
		}
		entries := make(map[string]json.RawMessage)
		if payload, ok := root[key]; ok {
			entries, err = configObject(payload)
			if err != nil {
				return nil, false, err
			}
		}
		next, err := json.Marshal(entry)
		if err != nil {
			return nil, false, err
		}
		if current, ok := entries[serverID]; ok {
			parsed, err := configObject(current)
			if err != nil {
				return nil, false, err
			}
			d1, _ := json.Marshal(parsed)
			d2, _ := json.Marshal(entry)
			if !bytes.Equal(d1, d2) {
				return nil, false, errors.New("the existing Docking Collar entry has different settings")
			}
			if !*remove {
				return raw, false, nil
			}
			delete(entries, serverID)
		} else if *remove {
			return raw, false, nil
		} else {
			entries[serverID] = next
		}
		root[key], err = json.Marshal(entries)
		if err != nil {
			return nil, false, err
		}
		raw, err = json.MarshalIndent(root, "", "  ")
		return append(raw, '\n'), true, err
	})
}

func configObject(raw []byte) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if !specengine.UniqueJSON(raw) || json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, errors.New("client configuration must be an unambiguous JSON object")
	}
	return object, nil
}

func configureCodex(out io.Writer, target, exe string, argv []string, endpoint string, preview, remove bool) error {
	quote := func(s string) string { raw, _ := json.Marshal(s); return string(raw) }
	block := "[mcp_servers." + serverID + "]\n"
	if endpoint == "" {
		args, _ := json.Marshal(argv)
		block += "command = " + quote(exe) + "\nargs = " + string(args) + "\n"
	} else {
		block += "url = " + quote(endpoint) + "\nbearer_token_env_var = \"COLLAR_BEARER\"\n"
	}
	if preview {
		_, err := io.WriteString(out, block)
		return err
	}
	if filepath.Ext(target) != ".toml" {
		return errors.New("select a TOML client configuration file")
	}
	section := startSection + block + endSection
	return updateConfig(out, target, remove, func(raw []byte, exists bool) ([]byte, bool, error) {
		original := string(raw)
		if strings.Contains(original, startSection) {
			if strings.Count(original, startSection) != 1 || strings.Count(original, endSection) != 1 ||
				!strings.Contains(original, section) {
				return nil, false, errors.New("the existing Docking Collar TOML entry has different settings")
			}
			if !remove {
				return raw, false, nil
			}
			return []byte(strings.Replace(original, section, "", 1)), true, nil
		}
		if strings.Contains(original, serverID) {
			return nil, false, errors.New("an unmanaged Docking Collar TOML entry already exists")
		}
		if remove {
			return raw, false, nil
		}
		if exists && original != "" && !strings.HasSuffix(original, "\n") {
			original += "\n"
		}
		return []byte(original + section), true, nil
	})
}

func updateConfig(out io.Writer, path string, remove bool,
	edit func([]byte, bool) ([]byte, bool, error)) error {
	// Serialize cooperating writers from read through swap.
	lock, err := os.OpenFile(path+".collar.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return errors.New("cannot open the client configuration lock")
	}
	defer lock.Close()
	if info, err := lock.Stat(); err != nil || !info.Mode().IsRegular() ||
		syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("client configuration is busy")
	}
	original, err := readConfigFile(path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot read the client configuration")
	}
	proposed, changed, err := edit(original, exists)
	if err != nil {
		return err
	}
	if !changed {
		return json.NewEncoder(out).Encode(map[string]bool{"changed": false})
	}
	dir := filepath.Dir(path)
	stage, err := saveConfigCopy(dir, ".collar-config-", proposed)
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	if !exists {
		if remove || os.Link(stage, path) != nil {
			return errors.New("cannot create the client configuration without replacing a file")
		}
		return json.NewEncoder(out).Encode(map[string]bool{"changed": true})
	}
	backup, err := saveConfigCopy(dir, ".collar-backup-", original)
	if err != nil {
		return err
	}
	current, err := readConfigFile(path)
	if err != nil || !bytes.Equal(original, current) {
		return errors.New("client configuration changed while preparing the update")
	}
	if err := os.Rename(stage, path); err != nil {
		return errors.New("cannot replace the client configuration")
	}
	return json.NewEncoder(out).Encode(map[string]any{"changed": true, "backup": backup})
}

func saveConfigCopy(dir, pattern string, raw []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", errors.New("cannot stage the client configuration")
	}
	_, err = f.Write(raw)
	if saveErr := errors.Join(err, f.Sync(), f.Close()); saveErr != nil {
		_ = os.Remove(f.Name())
		return "", errors.New("cannot save the private configuration copy")
	}
	return f.Name(), nil
}
