package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
)

// Stdio serves one client whose bearer the local configuration supplies. The
// bearer and the grants are checked again for every message. When ctx ends, it
// finishes the current call and returns without waiting for more input.
func (s *Server) Stdio(ctx context.Context, in io.Reader, out io.Writer, token string) error {
	current := s.authenticator(token, true)
	first, err := current()
	if errors.Is(err, authority.ErrPolicy) {
		return err
	}
	if err != nil {
		return errors.New("the bearer does not match an active key and agent in the access policy")
	}
	bound := func() (authority.Principal, error) {
		p, err := current()
		if err == nil && p.Identity != first.Identity {
			err = authority.ErrRefused
		}
		return p, err
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxMessage)
	// A read of standard input cannot be interrupted, so it has its own goroutine.
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		for scanner.Scan() {
			select {
			case lines <- bytes.Clone(scanner.Bytes()):
			case <-ctx.Done():
				return
			}
		}
	}()
	writer := json.NewEncoder(out)
	var initialized, ready bool
	for {
		var line []byte
		var open bool
		select {
		case line, open = <-lines:
		case <-ctx.Done():
			return nil
		}
		if !open {
			return scanner.Err()
		}
		actionID := envelope.NewActionID()
		req, result := decode(line, actionID)
		if result.wire == nil {
			p, err := bound()
			switch {
			case len(req.ID) == 0:
				ready = ready || initialized && req.Method == "notifications/initialized"
				continue
			case errors.Is(err, authority.ErrPolicy):
				result = reject(req.ID, -32001, "The access policy is unavailable. The server log names the cause.", actionID)
			case err != nil:
				result = reject(req.ID, -32001, fmt.Sprintf("Agent %q is no longer admitted.", first.Identity), actionID)
			case (!ready && req.Method != "initialize" && req.Method != "ping") || (initialized && req.Method == "initialize"):
				result = reject(req.ID, -32002, "Invalid MCP initialization state", actionID)
			default:
				call, cancel := context.WithTimeout(ctx, CallTimeout)
				result = s.dispatch(call, req, p, bound, actionID)
				cancel()
				initialized = initialized || req.Method == "initialize" && result.wire.Error == nil
			}
		}
		if err := writer.Encode(result.wire); err != nil {
			return err
		}
	}
}
