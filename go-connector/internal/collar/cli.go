package collar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/mcp"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/secrets/local"
)

const usage = "collar init | serve | configure | doctor | list | describe | call | functions | invoke"

func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	switch args[0] {
	case "init":
		if len(args) != 2 {
			return errors.New("usage: collar init DIRECTORY")
		}
		if err := initialize(args[1]); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"config": filepath.Join(args[1], "collar.json")})
	case "configure":
		return configure(args[1:], out)
	case "serve", "doctor", "list", "describe", "call", "functions", "invoke":
	default:
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFile := flags.String("config", "collar.json", "Path to the collar configuration")
	token := flags.String("token-file", "", "Use this local bearer file")
	httpAddress := flags.String("http", "", "Loopback listen address or local MCP URL")
	stdio := flags.Bool("stdio", false, "Serve MCP over standard input/output")
	compact := flags.Bool("compact", false, "Use compact MCP discovery")
	track := flags.String("track", "documents", "Doctor track")
	filename := flags.String("path", "welcome.txt", "Doctor read path")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	config, err := loadConfig(*configFile)
	if err != nil {
		return err
	}
	if *token != "" {
		config.BearerFile, err = filepath.Abs(*token)
		if err != nil {
			return errors.New("invalid local bearer path")
		}
	}
	if args[0] == "serve" {
		if flags.NArg() != 0 || *stdio == (*httpAddress != "") {
			return errors.New("usage: collar serve --stdio or --http 127.0.0.1:8787 [--config FILE]")
		}
		app, err := open(ctx, config)
		if err != nil {
			return err
		}
		defer app.close()
		if *httpAddress != "" {
			return serveHTTP(ctx, app.server, *httpAddress, *compact, stderr)
		}
		ctx = mcp.WithCompactDiscovery(ctx, *compact)
		if file, ok := in.(io.Closer); ok {
			stop := context.AfterFunc(ctx, func() { _ = file.Close() })
			defer stop()
		}
		return app.stdio(ctx, in, out, "")
	}
	if *stdio {
		return errors.New("--stdio is a serve option")
	}
	client, err := newClient(ctx, config, *httpAddress, *compact && args[0] != "functions")
	if err != nil {
		return err
	}
	defer client.close()
	return runCommand(ctx, client, args[0], flags.Args(), *track, *filename, out)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

func serveHTTP(ctx context.Context, server *mcp.Server, address string, compact bool, log io.Writer) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || !loopback(host) {
		return errors.New("HTTP listener requires a loopback address and port")
	}
	if host == "localhost" {
		address = net.JoinHostPort("127.0.0.1", port)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return errors.New("cannot start local HTTP listener")
	}
	defer listener.Close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if compact && len(r.Header.Values("X-Agent-Discovery")) == 0 {
			r.Header.Set("X-Agent-Discovery", "compact")
		}
		server.ServeHTTP(w, r)
	})
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			timeout, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = httpServer.Shutdown(timeout)
			_ = httpServer.Close()
		case <-done:
		}
	}()
	fmt.Fprintf(log, "http://%s/connector/mcp\n", listener.Addr())
	if err := httpServer.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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

type client struct {
	app     *application
	http    *http.Client
	target  string
	bearer  string
	compact bool
}

func localHTTP(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !loopback(u.Hostname()) ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("MCP URL must select a local HTTP endpoint")
	}
	if u.Path == "" {
		u.Path = "/connector/mcp"
	}
	if u.Hostname() == "localhost" && u.Scheme == "http" {
		port := u.Port()
		u.Host = "127.0.0.1"
		if port != "" {
			u.Host = net.JoinHostPort(u.Host, port)
		}
	}
	return u, nil
}

func newClient(ctx context.Context, config Config, address string, compact bool) (*client, error) {
	c := &client{compact: compact}
	if address == "" {
		app, err := open(ctx, config)
		if err != nil {
			return nil, err
		}
		c.app = app
		return c, nil
	}
	u, err := localHTTP(address)
	if err != nil {
		return nil, err
	}
	bearer, err := (local.Source{}).Read(ctx, "file:"+config.BearerFile)
	if err != nil {
		return nil, errors.New("local HTTP bearer unavailable")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	c.http = &http.Client{Timeout: 45 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	c.target, c.bearer = u.String(), bearer
	return c, nil
}

func (c *client) close() {
	if c.app != nil {
		_ = c.app.close()
	}
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *client) send(ctx context.Context, requests []exchange) ([]reply, error) {
	initID := 1
	full := append([]exchange{
		{JSONRPC: "2.0", ID: &initID, Method: "initialize", Params: map[string]any{"protocolVersion": "2025-11-25",
			"capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "collar", "version": "1"}}},
		{JSONRPC: "2.0", Method: "notifications/initialized"},
	}, requests...)
	var result []reply
	if c.app != nil {
		var input, output bytes.Buffer
		encoder := json.NewEncoder(&input)
		for _, request := range full {
			if err := encoder.Encode(request); err != nil {
				return nil, err
			}
		}
		if err := c.app.stdio(mcp.WithCompactDiscovery(ctx, c.compact), &input, &output, ""); err != nil {
			return nil, err
		}
		decoder := json.NewDecoder(&output)
		for {
			var r reply
			if err := decoder.Decode(&r); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, err
			}
			result = append(result, r)
		}
	} else {
		for _, request := range full {
			r, err := c.sendHTTP(ctx, request)
			if err != nil {
				return nil, err
			}
			if request.ID != nil {
				result = append(result, r)
			}
		}
	}
	if len(result) != len(requests)+1 || result[0].ID != initID || result[0].Error != nil {
		return nil, errors.New("MCP initialization or response sequence failed")
	}
	for i, request := range requests {
		if result[i+1].ID != *request.ID {
			return nil, errors.New("MCP response ID mismatch")
		}
	}
	return result[1:], nil
}

func (c *client) sendHTTP(ctx context.Context, request exchange) (reply, error) {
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
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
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
		return r, fmt.Errorf("MCP HTTP status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return r, errors.New("invalid MCP HTTP response")
	}
	return r, nil
}

func rpc(id int, method string, params any) exchange {
	return exchange{JSONRPC: "2.0", ID: &id, Method: method, Params: params}
}

func invoke(id int, name string, args any) exchange {
	return rpc(id, "tools/call", map[string]any{"name": name, "arguments": args})
}

func runCommand(ctx context.Context, c *client, name string, args []string, track, file string, out io.Writer) error {
	var request exchange
	switch name {
	case "doctor":
		if len(args) != 0 {
			return errors.New("doctor accepts options only")
		}
		return doctor(ctx, c, track, file, out)
	case "list", "functions":
		if len(args) != 0 {
			return errors.New("list and functions accept options only")
		}
		request = rpc(2, "tools/list", map[string]string{})
	case "describe":
		if len(args) != 1 {
			return errors.New("usage: collar describe [OPTIONS] TOOL")
		}
		request = invoke(2, "describe_tool", map[string]string{"name": args[0]})
	case "call", "invoke":
		if len(args) < 1 || len(args) > 2 {
			return errors.New("usage: collar call [OPTIONS] TOOL [JSON-ARGUMENTS]")
		}
		body := json.RawMessage("{}")
		if len(args) == 2 {
			body = json.RawMessage(args[1])
		}
		var input map[string]json.RawMessage
		if json.Unmarshal(body, &input) != nil || input == nil {
			return errors.New("tool arguments must be a JSON object")
		}
		request = invoke(2, args[0], body)
	}
	result, err := c.send(ctx, []exchange{request})
	if err != nil {
		return err
	}
	if result[0].Error != nil {
		return errors.New("MCP request refused")
	}
	if name == "functions" {
		return emitFunctions(out, result[0].Result)
	}
	if _, err := fmt.Fprintln(out, string(result[0].Result)); err != nil {
		return err
	}
	if request.Method == "tools/call" && !toolSucceeded(result[0]) {
		return errors.New("tool call failed")
	}
	return nil
}

func emitFunctions(out io.Writer, raw json.RawMessage) error {
	var list struct {
		Tools []struct {
			Name, Description string
			InputSchema       json.RawMessage
		}
	}
	if json.Unmarshal(raw, &list) != nil {
		return errors.New("invalid tool catalogue")
	}
	functions := make([]map[string]any, 0, len(list.Tools))
	for _, tool := range list.Tools {
		functions = append(functions, map[string]any{"type": "function", "name": tool.Name,
			"description": tool.Description, "parameters": tool.InputSchema})
	}
	return json.NewEncoder(out).Encode(functions)
}

func toolSucceeded(r reply) bool {
	var result struct{ IsError bool }
	return r.Error == nil && len(r.Result) != 0 && json.Unmarshal(r.Result, &result) == nil && !result.IsError
}

func doctor(ctx context.Context, client *client, track, file string, out io.Writer) error {
	args := map[string]string{"track": track, "path": file}
	replies, err := client.send(ctx, []exchange{
		invoke(2, "fs_read", args),
		invoke(3, "fs_read", map[string]string{"track": "unconfigured", "path": file}),
		invoke(4, "fs_read", args),
	})
	if err != nil {
		return err
	}
	if !toolSucceeded(replies[0]) || toolSucceeded(replies[1]) || !toolSucceeded(replies[2]) {
		return errors.New("doctor expected an authorized read, a scope refusal, and a recovered read")
	}
	return json.NewEncoder(out).Encode(map[string]bool{"authorized_read": true, "scope_refused": true, "read_recovered": true})
}
