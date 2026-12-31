package collar

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/audit"
	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/mcp"
	"github.com/ReticleWorks/docking-collar/internal/version"
)

const usage = `Docking Collar connects AI agents to your folders, tools and services over MCP.

Usage: collar COMMAND [OPTIONS]

  init DIRECTORY     Create a configuration, a policy, two sample agents and two folders
  serve              Serve MCP over --stdio or --http ADDRESS
  configure          Add Docking Collar to Claude Code, Codex or VS Code
  doctor             Check the configuration with real calls
  list               List the tools the agent can call, with their schemas
  describe TOOL      Show one tool
  call TOOL [JSON]   Call one tool (invoke is the same)
  functions          Print the tools as function definitions for a model API
  version            Print the version

Run "collar COMMAND --help" for the options of a command.
`

var commands = map[string]string{
	"serve":     "collar serve --stdio | --http ADDRESS [OPTIONS]\n\nServe MCP to one client over standard input and output, or to many over HTTP.",
	"doctor":    "collar doctor [OPTIONS]\n\nRead each folder as the agent, check that an unknown folder is refused, and list problems.\nIt never writes, so it can run beside a server.",
	"list":      "collar list [OPTIONS]\n\nPrint the tools the agent can call.",
	"describe":  "collar describe [OPTIONS] TOOL\n\nPrint one tool with its input schema.",
	"call":      "collar call [OPTIONS] TOOL [JSON-ARGUMENTS]\n\nCall one tool as the agent, for example:\n  collar call documents_read '{\"path\":\"welcome.txt\"}'",
	"functions": "collar functions [OPTIONS]\n\nPrint the tools as JSON function definitions.",
}

// Run executes one command line.
func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		_, err := io.WriteString(out, usage)
		return err
	}
	name, args := args[0], args[1:]
	switch name {
	case "version", "--version", "-version":
		_, err := fmt.Fprintln(out, "collar", version.Version)
		return err
	case "init":
		return runInit(args, out)
	case "configure":
		return configure(args, out)
	case "invoke":
		name = "call"
	}
	help, ok := commands[name]
	if !ok {
		return fmt.Errorf("unknown command %q; run \"collar help\"", name)
	}
	flags := newFlags(name, help, out)
	configFile := flags.String("config", "collar.json", "collar.json `FILE`")
	tokenFile := flags.String("token-file", "", "act as the agent whose bearer is in this `FILE`, instead of COLLAR_BEARER or bearer_file")
	compact := flags.Bool("compact", false, "offer one tool for each group instead of every tool")
	var address, track, path *string
	var stdio, remote, checkMCP *bool
	if name == "serve" {
		stdio = flags.Bool("stdio", false, "serve one client over standard input and output")
		address = flags.String("http", "", "listen on this `ADDRESS`, for example 127.0.0.1:8787")
		remote = flags.Bool("allow-remote", false, "accept an address that other computers can reach (see docs/remote-clients.md)")
	} else {
		address = flags.String("http", "", "use the running server at this `URL` instead of starting one")
	}
	if name == "doctor" {
		checkMCP = flags.Bool("mcp", false, "check sign-in, tool annotations and a safe read on --http URL instead of folders")
		track = flags.String("track", "", "check only this `FOLDER`")
		path = flags.String("path", "", "read this `FILE` in the folder instead of listing it")
	}
	if err := flags.Parse(args); err != nil {
		return helpShown(err)
	}
	if name == "doctor" && *checkMCP && (*address == "" || *track != "" || *path != "" || flags.NArg() != 0) {
		return errors.New("doctor --mcp needs --http URL and takes no folder or file")
	}
	config, err := loadConfig(*configFile)
	if err != nil {
		return err
	}
	if name == "serve" {
		if flags.NArg() != 0 || *stdio == (*address != "") {
			return errors.New("serve needs either --stdio or --http ADDRESS")
		}
		app, err := open(ctx, config, audit.OpenLocal, stderr)
		if err != nil {
			return err
		}
		defer app.close()
		app.server.CompactByDefault = *compact
		if *stdio {
			return serveStdio(mcp.WithCompact(ctx, *compact), app, *tokenFile, in, out, stderr)
		}
		if err := app.registerTransfers(); err != nil {
			return err
		}
		if config.OAuth.Enabled {
			if err := app.registerOAuth(ctx); err != nil {
				return err
			}
		}
		return serveHTTP(ctx, app, *address, *remote || config.AllowRemote, stderr)
	}
	// Only a call can write, or create the message stream.
	openLog := audit.OpenLocal
	if name != "call" {
		openLog = audit.InspectLocal
		config.Messaging.Provision = false
	}
	client, err := newClient(ctx, config, openLog, *address, *tokenFile, *compact && name != "functions", stderr)
	if err != nil {
		return err
	}
	defer client.close()
	if name == "doctor" {
		if flags.NArg() != 0 {
			return errors.New("doctor takes options only")
		}
		if *checkMCP {
			return doctorMCP(ctx, client, out)
		}
		return doctor(ctx, client, config, *track, *path, out)
	}
	return runCommand(ctx, client, name, flags.Args(), out)
}

// newFlags prints help to the output, because it was asked for.
func newFlags(name, help string, out io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(out)
	flags.Usage = func() {
		fmt.Fprintf(out, "Usage: %s\n", help)
		options := false
		flags.VisitAll(func(*flag.Flag) { options = true })
		if options {
			fmt.Fprintln(out, "\nOptions:")
			flags.PrintDefaults()
		}
	}
	return flags
}

func helpShown(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func runInit(args []string, out io.Writer) error {
	flags := newFlags("init", "collar init DIRECTORY\n\nCreate DIRECTORY with collar.json, policy.json, the agents writer and reader, and the\nfolders workspace and documents. DIRECTORY must not exist.", out)
	if err := flags.Parse(args); err != nil {
		return helpShown(err)
	}
	if flags.NArg() != 1 {
		return errors.New("usage: collar init DIRECTORY")
	}
	if err := initialize(flags.Arg(0)); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"config": filepath.Join(flags.Arg(0), "collar.json")})
}

func serveStdio(ctx context.Context, app *application, tokenFile string, in io.Reader, out, stderr io.Writer) error {
	token, err := readBearer(ctx, app.config, tokenFile)
	if err != nil {
		return err
	}
	for _, warning := range app.warnings() {
		fmt.Fprintln(stderr, "collar: warning:", warning)
	}
	return app.server.Stdio(ctx, in, out, token)
}

// listenAddress refuses a reachable address without every setting that a
// remote client needs. Each request must carry a bearer in every case.
func listenAddress(app *application, address string, remote bool) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("--http %s: use HOST:PORT, for example 127.0.0.1:8787", address)
	}
	if host == "localhost" {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	if authority.IsLoopback(host) {
		return address, nil
	}
	if !remote {
		return "", fmt.Errorf("--http %s can be reached from other computers. Listen on 127.0.0.1, or add --allow-remote (or \"allow_remote\": true)", address)
	}
	if len(app.config.Hosts) == 0 {
		return "", errors.New("a remote listener needs allowed_hosts: list the host names that clients use")
	}
	policy, err := app.policy.Current()
	if err != nil {
		return "", err
	}
	if !policy.HasPublicKey() && !app.config.OAuth.Enabled {
		return "", errors.New("a remote listener needs a bearer that is valid remotely: give a key in the policy \"network\": \"public\", or enable oauth")
	}
	return address, nil
}

func serveHTTP(ctx context.Context, app *application, address string, remote bool, stderr io.Writer) error {
	address, err := listenAddress(app, address, remote)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: app.server, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: mcp.CallTimeout + 30*time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		timeout, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(timeout)
		_ = server.Close()
	})
	defer stop()
	fmt.Fprintf(stderr, "http://%s%s\n", listener.Addr(), mcp.EndpointPath)
	app.summary(stderr)
	if host, _, _ := net.SplitHostPort(address); !authority.IsLoopback(host) {
		fmt.Fprintln(stderr, "collar: warning: this listener has no TLS. Put an HTTPS proxy or a tunnel in front of it.")
	}
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped // the calls in progress still use the receipt stores
	return nil
}

func (a *application) summary(out io.Writer) {
	list := func(names []string) string {
		if len(names) == 0 {
			return "none"
		}
		return strings.Join(names, ", ")
	}
	var folders []string
	for _, track := range a.config.Tracks {
		if track.ReadOnly {
			folders = append(folders, track.Name+" (read-only)")
		} else {
			folders = append(folders, track.Name)
		}
	}
	messaging := "off"
	if a.config.Messaging.URL != "" {
		messaging = a.config.Messaging.URL
	}
	oauth := "off"
	if a.config.OAuth.Enabled {
		oauth = "for " + list(a.config.OAuth.Agents)
	}
	fmt.Fprintf(out, "collar %s: folders %s; services %s; messaging %s; oauth %s\n", version.Version, list(folders), list(a.services), messaging, oauth)
	for _, warning := range a.warnings() {
		fmt.Fprintln(out, "collar: warning:", warning)
	}
}

// readBearer finds the caller's bearer: --token-file, then COLLAR_BEARER, then
// bearer_file.
func readBearer(ctx context.Context, config Config, tokenFile string) (string, error) {
	switch {
	case tokenFile != "":
		absolute, err := filepath.Abs(tokenFile)
		if err != nil {
			return "", err
		}
		if err := config.outside(absolute); err != nil {
			return "", fmt.Errorf("--token-file: %w", err)
		}
		return readSecret(ctx, "--token-file", "file:"+absolute)
	case os.Getenv(bearerVariable) != "":
		return readSecret(ctx, bearerVariable, "env:"+bearerVariable)
	case config.BearerFile != "":
		return readSecret(ctx, "bearer_file", "file:"+config.BearerFile)
	}
	return "", fmt.Errorf("no bearer: pass --token-file FILE, set %s, or add bearer_file to %s", bearerVariable, config.file)
}
