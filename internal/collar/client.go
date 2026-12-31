package collar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
	"github.com/ReticleWorks/docking-collar/internal/secrets/local"
	"github.com/ReticleWorks/docking-collar/internal/version"
)

const protocolVersion = "2025-11-25"

// maxReply bounds a reply. A 3 MiB binary page is sent twice as base64.
const maxReply = 32 << 20

func readSecret(ctx context.Context, source, ref string) (string, error) {
	value, err := local.Source{}.Read(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("%s: %w", source, err)
	}
	return value, nil
}

type exchange struct {
	JSONRPC string `json:"jsonrpc"`
	ID      *int   `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type reply struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// client speaks MCP to a server in this process, or to a running one.
type client struct {
	app     *application
	http    *http.Client
	target  string
	bearer  string
	compact bool
}

// endpoint reads an MCP URL. A bearer is sent in the clear only to this machine.
func endpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("--http needs a URL without credentials, such as http://127.0.0.1:8787%s", mcp.EndpointPath)
	}
	if u.Scheme == "http" && !authority.IsLoopback(u.Hostname()) {
		return "", errors.New("--http needs an https URL for a server on another computer")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = mcp.EndpointPath
	}
	return u.String(), nil
}

func newClient(ctx context.Context, config Config, openLog func(string) (*audit.Local, error), address, tokenFile string, compact bool, stderr io.Writer) (*client, error) {
	bearer, err := readBearer(ctx, config, tokenFile)
	if err != nil {
		return nil, err
	}
	c := &client{compact: compact, bearer: bearer}
	if address == "" {
		c.app, err = open(ctx, config, openLog, stderr)
		return c, err
	}
	if c.target, err = endpoint(address); err != nil {
		return nil, err
	}
	c.http = &http.Client{Timeout: mcp.CallTimeout + 15*time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // never send the bearer to another address
	}}
	return c, nil
}

func (c *client) close() {
	if c.app != nil {
		c.app.close()
	}
}

func handshake() []exchange {
	start := 1
	return []exchange{
		{JSONRPC: "2.0", ID: &start, Method: "initialize", Params: map[string]any{"protocolVersion": protocolVersion,
			"capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "collar", "version": version.Version}}},
		{JSONRPC: "2.0", Method: "notifications/initialized"},
	}
}

// send starts an MCP session and returns one reply for each request.
func (c *client) send(ctx context.Context, requests []exchange) ([]reply, error) {
	all := append(handshake(), requests...)
	replies, err := c.exchange(ctx, all)
	if err != nil {
		return nil, err
	}
	if len(replies) != len(requests)+1 {
		return nil, errors.New("the server did not answer every request")
	}
	if problem := replies[0].Error; problem != nil {
		return nil, errors.New("the server refused to start a session: " + problem.Message)
	}
	return replies[1:], nil
}

func (c *client) exchange(ctx context.Context, requests []exchange) ([]reply, error) {
	var replies []reply
	if c.app == nil {
		for _, request := range requests {
			r, err := c.post(ctx, request)
			if err != nil {
				return nil, err
			}
			if request.ID != nil {
				replies = append(replies, r)
			}
		}
		return replies, nil
	}
	var input, output bytes.Buffer
	encoder := json.NewEncoder(&input)
	for _, request := range requests {
		if err := encoder.Encode(request); err != nil {
			return nil, err
		}
	}
	if err := c.app.server.Stdio(mcp.WithCompact(ctx, c.compact), &input, &output, c.bearer); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(&output)
	for {
		var r reply
		if err := decoder.Decode(&r); errors.Is(err, io.EOF) {
			return replies, nil
		} else if err != nil {
			return nil, err
		}
		replies = append(replies, r)
	}
}

func (c *client) post(ctx context.Context, request exchange) (reply, error) {
	var r reply
	raw, err := json.Marshal(request)
	if err != nil {
		return r, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.target, bytes.NewReader(raw))
	if err != nil {
		return r, err
	}
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", protocolVersion)
	if c.compact {
		req.Header.Set("X-Agent-Discovery", "compact")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	if request.ID == nil && resp.StatusCode == http.StatusAccepted {
		return r, nil
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error struct{ Message string }
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&refusal)
		return r, fmt.Errorf("the server replied with HTTP status %d. %s", resp.StatusCode, refusal.Error.Message)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&r); err != nil {
		return r, fmt.Errorf("the server sent an invalid MCP reply: %w", err)
	}
	return r, nil
}

func rpc(id int, method string, params any) exchange {
	return exchange{JSONRPC: "2.0", ID: &id, Method: method, Params: params}
}

func invoke(id int, name string, args any) exchange {
	return rpc(id, "tools/call", map[string]any{"name": name, "arguments": args})
}

func runCommand(ctx context.Context, c *client, name string, args []string, out io.Writer) error {
	request := rpc(2, "tools/list", map[string]string{})
	switch {
	case name == "describe" && len(args) == 1:
		request = invoke(2, "describe_tool", map[string]string{"name": args[0]})
	case name == "call" && (len(args) == 1 || len(args) == 2):
		input := map[string]json.RawMessage{}
		if len(args) == 2 {
			if err := json.Unmarshal([]byte(args[1]), &input); err != nil || input == nil {
				return errors.New("the tool arguments must be one JSON object in one shell argument")
			}
			request = invoke(2, args[0], json.RawMessage(args[1]))
		} else {
			request = invoke(2, args[0], input)
		}
	case name != "describe" && name != "call" && len(args) == 0:
	default:
		return fmt.Errorf("wrong arguments; run \"collar %s --help\". Options go before the tool name", name)
	}
	replies, err := c.send(ctx, []exchange{request})
	if err != nil {
		return err
	}
	if problem := replies[0].Error; problem != nil {
		return errors.New("the server refused the request: " + problem.Message)
	}
	if name == "functions" {
		return printFunctions(out, replies[0].Result)
	}
	if _, err := fmt.Fprintln(out, string(replies[0].Result)); err != nil {
		return err
	}
	if request.Method == "tools/call" && !replies[0].succeeded() {
		return errors.New("the tool call failed; the result above says why")
	}
	return nil
}

func printFunctions(out io.Writer, raw json.RawMessage) error {
	var list struct {
		Tools []struct {
			Name, Description string
			InputSchema       json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	functions := make([]map[string]any, 0, len(list.Tools))
	for _, tool := range list.Tools {
		functions = append(functions, map[string]any{"type": "function", "name": tool.Name,
			"description": tool.Description, "parameters": tool.InputSchema})
	}
	return json.NewEncoder(out).Encode(functions)
}

func (r reply) succeeded() bool {
	var result struct{ IsError bool }
	return r.Error == nil && json.Unmarshal(r.Result, &result) == nil && !result.IsError
}

// failure is the text of a failed tool call.
func (r reply) failure() string {
	var result struct {
		Structured struct {
			Error struct{ Message string }
		} `json:"structuredContent"`
	}
	_ = json.Unmarshal(r.Result, &result)
	return result.Structured.Error.Message
}

// doctor reads every folder as the agent, tries one that does not exist, and
// reads again, so a refusal is known not to break the session.
func doctor(ctx context.Context, c *client, config Config, track, path string, out io.Writer) error {
	var folders []string
	for _, folder := range config.Tracks {
		if track == "" || track == folder.Name {
			folders = append(folders, folder.Name)
		}
	}
	if track != "" && len(folders) == 0 {
		return fmt.Errorf("%s has no folder %q", config.file, track)
	}
	tool, args := "fs_list", func(folder string) map[string]string { return map[string]string{"track": folder} }
	if path != "" {
		if track == "" {
			return errors.New("--path needs --track")
		}
		tool, args = "fs_read", func(folder string) map[string]string { return map[string]string{"track": folder, "path": path} }
	}
	requests := []exchange{invoke(2, authority.CapabilitiesTool, map[string]int{"limit": 1})}
	for _, folder := range append(append(folders, "unconfigured_folder"), folders...) {
		requests = append(requests, invoke(len(requests)+2, tool, args(folder)))
	}
	replies, err := c.send(ctx, requests)
	if err != nil {
		return err
	}
	var facts struct {
		Structured struct {
			Version string
			Caller  struct{ Agent string }
			Tools   int `json:"tool_count"`
		} `json:"structuredContent"`
	}
	if !replies[0].succeeded() || json.Unmarshal(replies[0].Result, &facts) != nil {
		return errors.New("the server does not answer " + authority.CapabilitiesTool)
	}
	report := map[string]any{"agent": facts.Structured.Caller.Agent, "version": facts.Structured.Version, "tools": facts.Structured.Tools}
	readable, recovered, reason := []string{}, 0, ""
	first, refusal, second := replies[1:1+len(folders)], replies[1+len(folders)], replies[2+len(folders):]
	for i, folder := range folders {
		if first[i].succeeded() {
			readable = append(readable, folder)
		} else if reason == "" {
			reason = first[i].failure()
		}
		if second[i].succeeded() {
			recovered++
		}
	}
	report["readable_folders"] = readable
	report["authorized_read"] = len(readable) > 0
	report["scope_refused"] = !refusal.succeeded()
	report["read_recovered"] = recovered == len(readable) && recovered > 0
	if c.app != nil {
		report["warnings"] = append([]string{}, c.app.warnings()...)
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	switch {
	case refusal.succeeded() || recovered != len(readable):
		return errors.New("doctor found that a refused call is not handled correctly")
	case len(folders) > 0 && len(readable) == 0:
		return fmt.Errorf("agent %q can read none of the folders %s: %s", facts.Structured.Caller.Agent, strings.Join(folders, ", "), reason)
	}
	return nil
}
