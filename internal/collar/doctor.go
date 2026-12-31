package collar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/authority"
)

// Report only local check names and counts. Even an error reply can echo a bearer.
func doctorMCP(ctx context.Context, c *client, out io.Writer) error {
	check := func(req exchange, dst any) bool {
		r, err := c.post(ctx, req)
		return err == nil && r.ID == *req.ID && r.Error == nil && (req.Method != "tools/call" || r.succeeded()) && json.Unmarshal(r.Result, dst) == nil
	}
	start := handshake()

	var init struct {
		ProtocolVersion string
		Capabilities    struct{ Tools map[string]any }
	}
	if !check(start[0], &init) || init.ProtocolVersion != protocolVersion || init.Capabilities.Tools == nil {
		return errors.New("MCP initialize failed: check the endpoint and bearer")
	}
	if _, err := c.post(ctx, start[1]); err != nil {
		return errors.New("MCP session failed")
	}

	var facts struct {
		Structured struct{ Caller struct{ Agent string } } `json:"structuredContent"`
	}
	if !check(invoke(2, authority.CapabilitiesTool, map[string]int{"limit": 1}), &facts) || strings.TrimSpace(facts.Structured.Caller.Agent) == "" {
		return errors.New("MCP principal check failed")
	}

	var list struct {
		Tools []struct {
			Name        string
			Annotations map[string]any
		}
		NextCursor string
	}
	if !check(rpc(3, "tools/list", nil), &list) || len(list.Tools) == 0 || list.NextCursor != "" {
		return errors.New("MCP tools/list failed or returned an empty or incomplete catalog")
	}
	describe := false
	for _, tool := range list.Tools {
		if tool.Name == "" {
			return errors.New("MCP tools/list returned an unnamed tool")
		}
		for _, key := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			if _, ok := tool.Annotations[key].(bool); !ok {
				return errors.New("MCP annotations failed: missing or invalid " + key)
			}
		}
		if tool.Name == "describe_tool" {
			describe = true
		}
	}
	// Compact catalogs expose only routers. Authentication, tools/list and all
	// four hints are checked above, but there is no describe_tool to probe.
	read := "skipped"
	if describe {
		req := invoke(4, "describe_tool", map[string]string{"name": authority.CapabilitiesTool})
		var result struct {
			Structured struct{ Tools []struct{ Name string } } `json:"structuredContent"`
		}
		if !check(req, &result) || len(result.Structured.Tools) != 1 || result.Structured.Tools[0].Name != authority.CapabilitiesTool {
			return errors.New("MCP read failed: describe_tool")
		}
		read = "passed"
	}
	return json.NewEncoder(out).Encode(map[string]any{"principal": "passed", "tools": len(list.Tools), "annotations": "passed", "read": read})
}
