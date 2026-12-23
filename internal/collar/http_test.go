package collar_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestLoopbackListener(t *testing.T) {
	f := setup(t)
	f.configure(t, func(doc object) { doc["allowed_origins"] = []string{"https://app.example"} })
	s := f.serve(t)
	bearer := "Bearer " + f.bearer(t, "writer")
	for _, test := range []struct {
		name   string
		status int
		header map[string]string
	}{
		{"admitted", 200, map[string]string{"Authorization": bearer}},
		{"no bearer", 401, nil},
		{"wrong bearer", 401, map[string]string{"Authorization": "Bearer wrong"}},
		{"another host name", 403, map[string]string{"Authorization": bearer, "Host": "rebound.example"}},
		{"another origin", 403, map[string]string{"Authorization": bearer, "Origin": "https://other.example"}},
		{"allowed origin", 200, map[string]string{"Authorization": bearer, "Origin": "https://app.example"}},
		{"loopback key through a proxy", 401, map[string]string{"Authorization": bearer, "X-Forwarded-For": "203.0.113.7"}},
	} {
		got := request(t, "POST", s.url, listTools, test.header)
		if got.status != test.status {
			t.Errorf("%s: status %d, want %d: %s", test.name, got.status, test.status, got.body)
		}
		if got.status == 401 && got.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate header", test.name)
		}
		if origin := test.header["Origin"]; got.status == 200 && got.header.Get("Access-Control-Allow-Origin") != origin {
			t.Errorf("%s: CORS header %q", test.name, got.header.Get("Access-Control-Allow-Origin"))
		}
	}
	preflight := request(t, "OPTIONS", s.url, "", map[string]string{"Origin": "https://app.example", "Access-Control-Request-Method": "POST"})
	if preflight.status != 204 || !strings.Contains(preflight.header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Errorf("preflight: %d %v", preflight.status, preflight.header)
	}
	if got := request(t, "POST", s.url, strings.Repeat(" ", 1<<20)+listTools, map[string]string{"Authorization": bearer}); got.status != 413 {
		t.Errorf("an oversized body: status %d", got.status)
	}
	if got := request(t, "POST", s.url, listTools, map[string]string{"Authorization": bearer, "Accept": "text/event-stream"}); !strings.HasPrefix(got.body, "event: message\ndata: {") {
		t.Errorf("event stream: %s", got.body)
	}
	// The policy is read again for every request.
	f.grant(t, "writer", object{"revoked": true})
	if got := request(t, "POST", s.url, listTools, map[string]string{"Authorization": bearer}); got.status != 401 {
		t.Errorf("a revoked agent: status %d", got.status)
	}
}

func TestRemoteListener(t *testing.T) {
	f := setup(t)
	serve := []string{"serve", "--config", f.config, "--http", "0.0.0.0:0"}
	requireFailure(t, "--allow-remote", serve...)
	requireFailure(t, "allowed_hosts", append(serve, "--allow-remote")...)
	f.configure(t, func(doc object) { doc["allow_remote"], doc["allowed_hosts"] = true, []string{"collar.example"} })
	requireFailure(t, `"network": "public"`, serve...)
	f.change(t, "policy.json", func(doc object) { doc["keys"].(object)["reader"].(object)["network"] = "public" })
	s := f.serve(t, "--http", "0.0.0.0:0")
	u, err := url.Parse(s.url)
	if err != nil {
		t.Fatal(err)
	}
	address := fmt.Sprintf("http://127.0.0.1:%s%s", u.Port(), u.Path)
	proxied := func(agent, host string) answer {
		return request(t, "POST", address, listTools, map[string]string{"Host": host, "X-Forwarded-For": "203.0.113.7",
			"Authorization": "Bearer " + f.bearer(t, agent)})
	}
	if got := proxied("reader", "collar.example"); got.status != 200 || !strings.Contains(got.body, "documents_read") {
		t.Errorf("a public key through a proxy: %d %s", got.status, got.body)
	}
	if got := proxied("writer", "collar.example"); got.status != 401 {
		t.Errorf("a loopback key through a proxy: %d", got.status)
	}
	if got := proxied("reader", "other.example"); got.status != 403 {
		t.Errorf("a host that is not allowed: %d", got.status)
	}
	if got := request(t, "POST", address, listTools, map[string]string{"Host": "collar.example"}); got.status != 401 {
		t.Errorf("no bearer: %d", got.status)
	}
	s.stop()
	if !strings.Contains(s.log.String(), "no TLS") {
		t.Errorf("the log does not warn about TLS: %s", s.log)
	}
	requireFailure(t, "https", "list", "--config", f.config, "--http", "http://collar.example/connector/mcp")
}
