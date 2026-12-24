package collar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"github.com/ReticleWorks/docking-collar/internal/adapters/specengine"
)

const serverID = "docking_collar"
const startSection = "# BEGIN DOCKING COLLAR\n"
const endSection = "# END DOCKING COLLAR\n"

func configure(args []string, out io.Writer) error {
	flags := newFlags("configure", "collar configure --client CLIENT [--config FILE] [--http URL] --preview\n"+
		"       collar configure --client CLIENT [--config FILE] [--http URL] --file FILE --apply | --remove\n\n"+
		"Print the entry for an MCP client, or add it to or remove it from the client's own configuration\nfile. Other entries in the file stay as they are, and a changed file is backed up first.", out)
	client := flags.String("client", "", "claude, codex or vscode")
	config := flags.String("config", "collar.json", "collar.json `FILE`")
	target := flags.String("file", "", "configuration `FILE` of the client: .mcp.json or ~/.claude.json, ~/.codex/config.toml, or .mcp.json for VS Code")
	httpURL := flags.String("http", "", "connect to the running server at this `URL`, with the bearer in COLLAR_BEARER")
	preview := flags.Bool("preview", false, "print the entry and change nothing")
	apply := flags.Bool("apply", false, "add the entry to --file")
	remove := flags.Bool("remove", false, "remove the entry from --file")
	if err := flags.Parse(args); err != nil {
		return helpShown(err)
	}
	modes := 0
	for _, mode := range []bool{*preview, *apply, *remove} {
		if mode {
			modes++
		}
	}
	if flags.NArg() != 0 || modes != 1 {
		return errors.New("choose one of --preview, --apply and --remove")
	}
	if !*preview && *target == "" {
		return errors.New("--apply and --remove need --file, the configuration file of the client")
	}
	loaded, err := loadConfig(*config)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	argv := []string{"serve", "--stdio", "--config", loaded.file}
	address := ""
	if *httpURL != "" {
		if address, err = endpoint(*httpURL); err != nil {
			return err
		}
	}
	entry := map[string]any{"type": "stdio", "command": exe, "args": argv}
	if address != "" {
		entry = map[string]any{"type": "http", "url": address, "headers": map[string]string{"Authorization": "Bearer ${" + bearerVariable + "}"}}
	}
	switch *client {
	case "claude":
	case "vscode":
		entry["tools"] = []string{"*"}
	case "codex":
		return configureCodex(out, *target, exe, argv, address, *preview, *remove)
	default:
		return errors.New("--client must be claude, codex or vscode")
	}
	if *preview {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(map[string]any{clientKey: map[string]any{serverID: entry}})
	}
	if filepath.Ext(*target) != ".json" {
		return errors.New("--file must be a .json file for this client")
	}
	return updateConfig(out, *target, *remove, func(raw []byte, exists bool) ([]byte, bool, error) {
		return editJSON(raw, exists, entry, *remove)
	})
}

// clientKey holds the servers in the JSON configuration of every such client.
const clientKey = "mcpServers"

func editJSON(raw []byte, exists bool, entry map[string]any, remove bool) ([]byte, bool, error) {
	if !exists {
		raw = []byte("{}")
	}
	root, err := configObject(raw)
	if err != nil {
		return nil, false, err
	}
	entries := map[string]json.RawMessage{}
	if payload, ok := root[clientKey]; ok {
		if entries, err = configObject(payload); err != nil {
			return nil, false, err
		}
	}
	current, present := entries[serverID]
	switch {
	case !present && remove:
		return raw, false, nil
	case present:
		var before, after any
		next, _ := json.Marshal(entry)
		if json.Unmarshal(current, &before) != nil || json.Unmarshal(next, &after) != nil || !reflect.DeepEqual(before, after) {
			return nil, false, errors.New("the file already has a " + serverID + " entry with other settings; remove it by hand first")
		}
		if !remove {
			return raw, false, nil
		}
		delete(entries, serverID)
	default:
		if entries[serverID], err = json.Marshal(entry); err != nil {
			return nil, false, err
		}
	}
	if root[clientKey], err = json.Marshal(entries); err != nil {
		return nil, false, err
	}
	raw, err = json.MarshalIndent(root, "", "  ")
	return append(raw, '\n'), true, err
}

func configObject(raw []byte) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if !specengine.UniqueJSON(raw) || json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, errors.New("the client configuration must be one JSON object without repeated fields")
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
		block += "url = " + quote(endpoint) + "\nbearer_token_env_var = " + quote(bearerVariable) + "\n"
	}
	if preview {
		_, err := io.WriteString(out, block)
		return err
	}
	if filepath.Ext(target) != ".toml" {
		return errors.New("--file must be a .toml file for Codex")
	}
	section := startSection + block + endSection
	return updateConfig(out, target, remove, func(raw []byte, exists bool) ([]byte, bool, error) {
		original := string(raw)
		if strings.Contains(original, startSection) {
			if strings.Count(original, startSection) != 1 || strings.Count(original, endSection) != 1 ||
				!strings.Contains(original, section) {
				return nil, false, errors.New("the file already has a Docking Collar section with other settings; remove it by hand first")
			}
			if !remove {
				return raw, false, nil
			}
			return []byte(strings.Replace(original, section, "", 1)), true, nil
		}
		if strings.Contains(original, serverID) {
			return nil, false, errors.New("the file already mentions " + serverID + " outside the managed section; remove it by hand first")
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
	// A lock on the folder keeps two collar commands from editing at once.
	lock, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("another program is editing files in " + filepath.Dir(path))
	}
	original, err := readConfigFile(path, clientLimit)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", path, err)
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
		if err := os.Link(stage, path); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]bool{"changed": true})
	}
	backup, err := saveConfigCopy(dir, ".collar-backup-", original)
	if err != nil {
		return err
	}
	current, err := readConfigFile(path, clientLimit)
	if err != nil || !bytes.Equal(original, current) {
		return errors.New("the file changed during the update; run the command again")
	}
	if err := os.Rename(stage, path); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"changed": true, "backup": backup})
}

func saveConfigCopy(dir, pattern string, raw []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, err = f.Write(raw)
	if saveErr := errors.Join(err, f.Sync(), f.Close()); saveErr != nil {
		_ = os.Remove(f.Name())
		return "", saveErr
	}
	return f.Name(), nil
}
