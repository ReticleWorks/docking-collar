package collar_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	issuer         = "https://collar.example"
	callback       = "https://client.example/callback"
	otherCallback  = "https://client.example/other"
	approvalSecret = "correct horse battery staple, twice over"
	verifier       = "a-code-verifier-that-is-long-enough-for-rfc-7636"
)

// oauthClient is a web client that reaches the server through a proxy.
type oauthClient struct {
	t    *testing.T
	base string
	id   string
}

func (f fixture) allowOAuth(t *testing.T, extra object) {
	t.Helper()
	if err := os.WriteFile(f.path("keys", "approval.key"), []byte(approvalSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	f.configure(t, func(doc object) {
		doc["allowed_hosts"] = []string{"collar.example"}
		oauth := object{"enabled": true, "issuer": issuer, "approval_secret_ref": "file:" + f.path("keys", "approval.key"),
			"agents": []string{"reader"}, "redirect_uris": []string{callback, otherCallback}}
		maps.Copy(oauth, extra)
		doc["oauth"] = oauth
	})
}

func newOAuthClient(t *testing.T, s server) *oauthClient {
	t.Helper()
	c := &oauthClient{t: t, base: strings.TrimSuffix(s.url, "/connector/mcp")}
	got := c.send("POST", "/oauth/register", `{"client_name":"Test","redirect_uris":["`+callback+`"]}`, nil)
	if got.status != 201 {
		t.Fatalf("register: %d %s", got.status, got.body)
	}
	c.id = got.field(t, "client_id")
	return c
}

func (a answer) field(t *testing.T, name string) string {
	t.Helper()
	var fields object
	if err := json.Unmarshal([]byte(a.body), &fields); err != nil {
		t.Fatalf("%v: %s", err, a.body)
	}
	value, _ := fields[name].(string)
	return value
}

func (c *oauthClient) send(method, path, body string, headers map[string]string) answer {
	c.t.Helper()
	all := map[string]string{"Host": "collar.example", "X-Forwarded-For": "203.0.113.7"}
	maps.Copy(all, headers)
	return request(c.t, method, c.base+path, body, all)
}

func (c *oauthClient) form(path string, fields map[string]string) answer {
	c.t.Helper()
	values := url.Values{}
	for name, value := range fields {
		values.Set(name, value)
	}
	return c.send("POST", path, values.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
}

// login is the valid request of this client, with some fields changed.
func (c *oauthClient) login(changes map[string]string) map[string]string {
	sum := sha256.Sum256([]byte(verifier))
	fields := map[string]string{"response_type": "code", "client_id": c.id, "redirect_uri": callback, "state": "a state & more",
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256", "resource": issuer + "/connector/mcp",
		"agent": "reader", "approval_secret": approvalSecret}
	maps.Copy(fields, changes)
	return fields
}

// approve logs in as the operator and returns the code.
func (c *oauthClient) approve() string {
	c.t.Helper()
	got := c.form("/oauth/authorize", c.login(nil))
	target, err := url.Parse(got.header.Get("Location"))
	if err != nil || got.status != 303 || !strings.HasPrefix(target.String(), callback+"?") {
		c.t.Fatalf("approval: %d %v %s", got.status, got.header, got.body)
	}
	if q := target.Query(); q.Get("state") != "a state & more" || q.Get("iss") != issuer || len(q.Get("code")) != 43 {
		c.t.Fatalf("the redirect is %s", target)
	}
	return target.Query().Get("code")
}

func (c *oauthClient) exchange(code string, changes map[string]string) answer {
	c.t.Helper()
	fields := map[string]string{"grant_type": "authorization_code", "code": code, "client_id": c.id, "redirect_uri": callback, "code_verifier": verifier}
	maps.Copy(fields, changes)
	return c.form("/oauth/token", fields)
}

func (c *oauthClient) call(token, tool, args string) answer {
	c.t.Helper()
	return c.send("POST", "/connector/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`,
		map[string]string{"Authorization": "Bearer " + token})
}

func TestOAuthLogin(t *testing.T) {
	f := setup(t)
	f.allowOAuth(t, nil)
	s := f.serve(t)
	c := newOAuthClient(t, s)

	// A client finds the login from the first refused request.
	refusal := c.call("wrong", "documents_read", "{}")
	_, metadata, _ := strings.Cut(refusal.header.Get("WWW-Authenticate"), `resource_metadata="`+issuer)
	if refusal.status != 401 || metadata == "" {
		t.Fatalf("the challenge: %d %v", refusal.status, refusal.header)
	}
	for _, path := range []string{strings.TrimSuffix(metadata, `"`), "/.well-known/oauth-protected-resource"} {
		if got := c.send("GET", path, "", nil); got.status != 200 || got.field(t, "resource") != issuer+"/connector/mcp" ||
			!strings.Contains(got.body, `"authorization_servers":["`+issuer+`"]`) {
			t.Fatalf("%s: %d %s", path, got.status, got.body)
		}
	}
	described := c.send("GET", "/.well-known/oauth-authorization-server", "", nil)
	if described.field(t, "issuer") != issuer || described.field(t, "authorization_endpoint") != issuer+"/oauth/authorize" ||
		described.field(t, "token_endpoint") != issuer+"/oauth/token" || described.field(t, "registration_endpoint") != issuer+"/oauth/register" ||
		!strings.Contains(described.body, `"code_challenge_methods_supported":["S256"]`) {
		t.Fatalf("server metadata: %s", described.body)
	}

	query := url.Values{}
	for name, value := range c.login(nil) { // even with the secret, a GET approves nothing
		query.Set(name, value)
	}
	page := c.send("GET", "/oauth/authorize?"+query.Encode(), "", nil)
	if page.status != 200 || !strings.Contains(page.body, "client.example") || strings.Contains(page.body, approvalSecret) ||
		!strings.Contains(page.header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("the approval page: %d %v %s", page.status, page.header, page.body)
	}
	token := c.exchange(c.approve(), nil)
	if token.status != 200 || token.field(t, "token_type") != "Bearer" || len(token.field(t, "access_token")) != 43 {
		t.Fatalf("token: %d %s", token.status, token.body)
	}
	access := token.field(t, "access_token")
	if got := c.call(access, "documents_read", `{"path":"welcome.txt"}`); got.status != 200 || !strings.Contains(got.body, "serving this local document") {
		t.Fatalf("a read with the token: %d %s", got.status, got.body)
	}
	if got := c.call(access, "workspace_write_file", `{"path":"a.txt","content":"x"}`); !strings.Contains(got.body, "CALL_REFUSED") {
		t.Fatalf("the token gives more than the policy: %s", got.body)
	}
	if log := s.log.String(); strings.Contains(log, access) || strings.Contains(log, approvalSecret) || !strings.Contains(log, `agent "reader"`) {
		t.Fatalf("the log: %s", log)
	}
	// The policy and the client can both end a token.
	second := c.exchange(c.approve(), nil).field(t, "access_token")
	if got := c.form("/oauth/revoke", map[string]string{"token": second}); got.status != 200 {
		t.Fatalf("revoke: %d", got.status)
	}
	if got := c.call(second, "documents_list", "{}"); got.status != 401 {
		t.Errorf("a revoked token: %d", got.status)
	}
	f.grant(t, "reader", object{"revoked": true})
	if got := c.call(access, "documents_list", "{}"); got.status != 401 {
		t.Errorf("a token of a revoked agent: %d", got.status)
	}
}

func TestOAuthRefusals(t *testing.T) {
	f := setup(t)
	f.allowOAuth(t, object{"token_seconds": 3})
	c := newOAuthClient(t, f.serve(t))
	if got := c.send("POST", "/oauth/register", `{"redirect_uris":["https://evil.example/callback"]}`, nil); got.status != 400 || got.field(t, "error") != "invalid_redirect_uri" {
		t.Errorf("registering an address that is not configured: %d %s", got.status, got.body)
	}
	for _, test := range []struct {
		name    string
		changes map[string]string
		status  int
		want    string // in the Location, or in the body when there is none
	}{
		{"plain PKCE", map[string]string{"code_challenge_method": "plain"}, 303, "error=invalid_request"},
		{"no PKCE", map[string]string{"code_challenge": ""}, 303, "error=invalid_request"},
		{"another resource", map[string]string{"resource": "https://other.example/mcp"}, 303, "error=invalid_target"},
		{"implicit flow", map[string]string{"response_type": "token"}, 303, "error=unsupported_response_type"},
		{"an address of another client", map[string]string{"redirect_uri": otherCallback}, 400, "invalid_request"},
		{"a longer address", map[string]string{"redirect_uri": callback + "/"}, 400, "invalid_request"},
		{"an unknown client", map[string]string{"client_id": "collar-0"}, 400, "invalid_request"},
		{"a wrong secret", map[string]string{"approval_secret": "guess"}, 403, "approval secret is wrong"},
		{"an agent that is not offered", map[string]string{"agent": "writer"}, 403, "does not admit"},
	} {
		got := c.form("/oauth/authorize", c.login(test.changes))
		place := got.body
		if test.status == 303 {
			place = got.header.Get("Location")
		}
		if got.status != test.status || !strings.Contains(place, test.want) || strings.Contains(got.header.Get("Location"), "code=") {
			t.Errorf("%s: %d %q %s", test.name, got.status, got.header.Get("Location"), got.body)
		}
	}
	for _, test := range []struct {
		name    string
		changes map[string]string
	}{
		{"a wrong verifier", map[string]string{"code_verifier": strings.Repeat("x", 43)}},
		{"another redirect_uri", map[string]string{"redirect_uri": otherCallback}},
		{"no redirect_uri", map[string]string{"redirect_uri": ""}},
	} {
		code := c.approve()
		if got := c.exchange(code, test.changes); got.status != 400 || got.field(t, "error") != "invalid_grant" {
			t.Errorf("%s: %d %s", test.name, got.status, got.body)
		}
		if got := c.exchange(code, nil); got.status != 400 {
			t.Errorf("%s did not use up the code: %d", test.name, got.status)
		}
	}
	code := c.approve()
	token := c.exchange(code, nil).field(t, "access_token")
	if got := c.call(token, "documents_list", "{}"); got.status != 200 {
		t.Errorf("a fresh token: %d", got.status)
	}
	if got := c.exchange(code, nil); got.status != 400 || got.field(t, "error") != "invalid_grant" {
		t.Errorf("a replayed code: %d %s", got.status, got.body)
	}
	if got := c.call(token, "documents_list", "{}"); got.status != 401 {
		t.Errorf("the token of a replayed code: %d", got.status)
	}
	token = c.exchange(c.approve(), nil).field(t, "access_token")
	if got := c.call(token, "documents_list", "{}"); got.status != 200 {
		t.Errorf("a second login: %d", got.status)
	}
	time.Sleep(3100 * time.Millisecond)
	if got := c.call(token, "documents_list", "{}"); got.status != 401 {
		t.Errorf("an expired token: %d", got.status)
	}
}

func TestOAuthIsOffByDefault(t *testing.T) {
	f := setup(t)
	s := f.serve(t)
	base := strings.TrimSuffix(s.url, "/connector/mcp")
	for method, paths := range map[string][]string{
		"GET":  {"/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource", "/oauth/authorize"},
		"POST": {"/oauth/register", "/oauth/authorize", "/oauth/token", "/oauth/revoke"},
	} {
		for _, path := range paths {
			if got := request(t, method, base+path, "", nil); got.status != 404 {
				t.Errorf("%s %s: %d", method, path, got.status)
			}
		}
	}
	if got := request(t, "POST", s.url, listTools, nil); got.header.Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("the challenge is %q", got.header.Get("WWW-Authenticate"))
	}
	s.stop()

	serve := []string{"serve", "--config", f.config, "--http", "127.0.0.1:0"}
	for cause, change := range map[string]object{
		"oauth.issuer \"http:":    {"issuer": "http://collar.example"},
		"allowed_hosts":           {"issuer": "https://elsewhere.example"},
		"oauth.redirect_uris":     {"redirect_uris": []string{}},
		"must be a full https":    {"redirect_uris": []string{"http://client.example/callback"}},
		"approval_secret_ref and": {"agents": []string{}},
		"at least 32":             {"approval_secret_ref": "file:" + f.path("keys", "short.key")},
		"an agent could reach it": {"approval_secret_ref": "file:" + f.path("workspace", "approval.key")},
		"oauth.token_seconds":     {"token_seconds": 1 << 30},
	} {
		if err := os.WriteFile(f.path("keys", "short.key"), []byte(strings.Repeat("x", 31)), 0o600); err != nil {
			t.Fatal(err)
		}
		f.allowOAuth(t, change)
		requireFailure(t, cause, serve...)
	}
}
