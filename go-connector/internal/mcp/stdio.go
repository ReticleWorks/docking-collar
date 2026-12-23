package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

// Stdio binds the process to one locally configured bearer. Auth and effective
// grants are evaluated by the same code used for HTTP on each message.
func (s *Server) Stdio(ctx context.Context, in io.Reader, out io.Writer, token string) error {
	current := s.authenticator(ctx, token, true)
	first, err := current()
	if err != nil {
		return errors.New("stdio principal was refused")
	}
	bound := func() (authority.Principal, error) {
		p, err := current()
		if err != nil || p.Identity != first.Identity {
			return authority.Principal{}, errors.New("stdio principal changed")
		}
		return p, nil
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxMessage)
	writer := json.NewEncoder(out)
	var initialized, ready bool
	for scanner.Scan() {
		actionID := envelope.NewActionID()
		req, result := decode(scanner.Bytes(), actionID)
		if result.wire == nil {
			p, err := bound()
			switch {
			case err != nil && len(req.ID) == 0:
				continue
			case err != nil:
				result = reject(req.ID, -32001, "Stdio principal no longer admitted", actionID)
			case len(req.ID) == 0:
				if req.Method == "notifications/initialized" && initialized {
					ready = true
				}
				continue
			case (!ready && req.Method != "initialize" && req.Method != "ping") ||
				(initialized && req.Method == "initialize"):
				result = reject(req.ID, -32002, "Invalid MCP initialization state", actionID)
			default:
				call, cancel := context.WithTimeout(ctx, 40*time.Second)
				result = s.dispatch(call, req, p, bound, actionID)
				cancel()
				if req.Method == "initialize" && result.wire.Error == nil {
					initialized = true
				}
			}
		}
		if err := writer.Encode(result.wire); err != nil {
			return err
		}
	}
	return scanner.Err()
}
