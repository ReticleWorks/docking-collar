package collar

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/ReticleWorks/docking-collar/internal/mcp"
)

const (
	codeLife            = time.Minute
	defaultTokenSeconds = 12 * 60 * 60
	maxTokenSeconds     = 30 * 24 * 60 * 60
	minApprovalSecret   = 32
	// maxRedirects also bounds the clients that can register, because a client
	// is one selection of these addresses.
	maxRedirects = 10
	maxOAuthBody = 64 << 10

	resourceMetadata = "/.well-known/oauth-protected-resource"
)

var (
	challengeS256 = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
	codeVerifier  = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")
)

// oauthDoor is an OAuth 2.1 authorization server for public clients with PKCE.
// The operator approves each login with a secret and picks the agent. Codes and
// tokens are random, live in memory only, and carry no grant of their own: every
// call checks the policy of the agent.
type oauthDoor struct {
	app    *application
	config OAuth
	secret [sha256.Size]byte
	codes  vault[authorization]
	tokens vault[access]

	mu      sync.Mutex          // guards clients, and each exchange of a code
	clients map[string][]string // redirect URIs by client_id
}

// authorization is what one approval allows its code to be exchanged for.
type authorization struct{ client, redirect, challenge, agent string }

// access is what a token stands for, with the hash of the code it came from.
type access struct {
	agent string
	code  [sha256.Size]byte
}

var errInvalidGrant = errors.New("the code is unknown, used or expired, or it does not match the client, the redirect_uri or the code_verifier")

func (a *application) registerOAuth(ctx context.Context) error {
	secret, err := a.credential(ctx, a.config.OAuth.ApprovalSecretRef)
	if err != nil {
		return fmt.Errorf("oauth.approval_secret_ref: %w", err)
	}
	if len(secret) < minApprovalSecret {
		return fmt.Errorf("oauth.approval_secret_ref: the secret needs at least %d characters", minApprovalSecret)
	}
	d := &oauthDoor{app: a, config: a.config.OAuth, secret: sha256.Sum256([]byte(secret)), clients: map[string][]string{}}
	for _, uri := range d.config.RedirectURIs {
		d.register([]string{uri}) // such a client stays known after a restart
	}
	routes := a.server.Routes
	routes.HandleFunc("GET "+resourceMetadata, d.describeResource)
	routes.HandleFunc("GET "+resourceMetadata+mcp.EndpointPath, d.describeResource)
	routes.HandleFunc("GET /.well-known/oauth-authorization-server", d.describeServer)
	routes.HandleFunc("POST /oauth/register", d.handleRegister)
	routes.HandleFunc("GET /oauth/authorize", d.handleAuthorize)
	routes.HandleFunc("POST /oauth/authorize", d.handleAuthorize)
	routes.HandleFunc("POST /oauth/token", d.handleToken)
	routes.HandleFunc("POST /oauth/revoke", d.handleRevoke)
	a.server.Issued = func(token string) (string, bool) {
		issued, ok := d.tokens.find(token)
		return issued.agent, ok
	}
	a.server.Challenge = fmt.Sprintf("Bearer resource_metadata=%q", d.config.Issuer+resourceMetadata+mcp.EndpointPath)
	return nil
}

func (d *oauthDoor) resource() string { return d.config.Issuer + mcp.EndpointPath }

// describeResource answers with RFC 9728 metadata.
func (d *oauthDoor) describeResource(w http.ResponseWriter, _ *http.Request) {
	writeOAuth(w, http.StatusOK, map[string]any{"resource": d.resource(), "resource_name": "Docking Collar",
		"authorization_servers": []string{d.config.Issuer}, "bearer_methods_supported": []string{"header"}})
}

// describeServer answers with RFC 8414 metadata.
func (d *oauthDoor) describeServer(w http.ResponseWriter, _ *http.Request) {
	issuer := d.config.Issuer
	writeOAuth(w, http.StatusOK, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/oauth/authorize",
		"token_endpoint": issuer + "/oauth/token", "registration_endpoint": issuer + "/oauth/register", "revocation_endpoint": issuer + "/oauth/revoke",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
		"revocation_endpoint_auth_methods_supported": []string{"none"}, "authorization_response_iss_parameter_supported": true})
}

// register gives equal clients one client_id, so registering is free to repeat.
func (d *oauthDoor) register(uris []string) string {
	uris = slices.Compact(slices.Sorted(slices.Values(uris)))
	id := "collar-" + digest(uris)[:32]
	d.mu.Lock()
	defer d.mu.Unlock()
	d.clients[id] = uris
	return id
}

func (d *oauthDoor) redirects(client string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.clients[client]
}

// handleRegister is RFC 7591 registration, limited to the configured addresses.
func (d *oauthDoor) handleRegister(w http.ResponseWriter, r *http.Request) {
	var metadata struct {
		RedirectURIs []string `json:"redirect_uris"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOAuthBody)).Decode(&metadata) != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "The body must be one JSON object.")
		return
	}
	unlisted := func(uri string) bool { return !slices.Contains(d.config.RedirectURIs, uri) }
	if len(metadata.RedirectURIs) == 0 || slices.ContainsFunc(metadata.RedirectURIs, unlisted) {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "Every redirect URI must be in oauth.redirect_uris of this server.")
		return
	}
	writeOAuth(w, http.StatusCreated, map[string]any{"client_id": d.register(metadata.RedirectURIs), "redirect_uris": metadata.RedirectURIs,
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code"}, "response_types": []string{"code"}})
}

// oauthParameters reads the query of a GET or the body of a POST. A repeated
// parameter is an error.
func oauthParameters(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBody)
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	values := r.PostForm
	if r.Method != http.MethodPost {
		values = r.Form
	}
	parameters := map[string]string{}
	for name, list := range values {
		if len(list) != 1 {
			return nil, errors.New("a parameter is repeated")
		}
		parameters[name] = list[0]
	}
	return parameters, nil
}

var approvalPage = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Docking Collar</title>
<h1>Connect a client to Docking Collar</h1>
<p>A client at <strong>{{.Host}}</strong> asks to act as one of your agents. Approve only a login that you started yourself.</p>
{{with .Problem}}<p role="alert"><strong>{{.}}</strong></p>{{end}}
<form method="post" action="/oauth/authorize">
{{range $name, $value := .Fields}}<input type="hidden" name="{{$name}}" value="{{$value}}">
{{end}}<p><label>Agent <select name="agent">{{range .Agents}}<option>{{.}}</option>{{end}}</select></label></p>
<p><label>Approval secret <input type="password" name="approval_secret" autocomplete="off" required></label></p>
<p><button>Approve</button></p>
</form>
</html>
`))

// handleAuthorize shows the approval page, and sends a code back once the
// operator has approved. Each step checks the whole request again.
func (d *oauthDoor) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q, err := oauthParameters(w, r)
	redirect := q["redirect_uri"]
	if err != nil || !slices.Contains(d.redirects(q["client_id"]), redirect) {
		// The address is not trusted, so the browser must not go there.
		oauthError(w, http.StatusBadRequest, "invalid_request", "The client_id is unknown, or it is not registered with this redirect_uri.")
		return
	}
	target, err := url.Parse(redirect)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "The redirect_uri is not valid.")
		return
	}
	back := func(name, value string) {
		query := target.Query()
		query.Set(name, value)
		query.Set("iss", d.config.Issuer)
		if state, ok := q["state"]; ok {
			query.Set("state", state)
		}
		target.RawQuery = query.Encode()
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, target.String(), http.StatusSeeOther)
	}
	switch {
	case q["response_type"] != "code":
		back("error", "unsupported_response_type")
		return
	case q["code_challenge_method"] != "S256" || !challengeS256.MatchString(q["code_challenge"]):
		back("error", "invalid_request")
		return
	case !d.isResource(q["resource"]):
		back("error", "invalid_target")
		return
	}
	status, problem := http.StatusOK, ""
	if r.Method == http.MethodPost {
		if err := d.approve(q["approval_secret"], q["agent"]); err != nil {
			fmt.Fprintf(d.app.log, "collar: oauth: a login from %s was refused: %v\n", target.Host, err)
			status, problem = http.StatusForbidden, err.Error()
		} else if code, _, err := d.codes.issue(q["agent"], authorization{q["client_id"], redirect, q["code_challenge"], q["agent"]}, codeLife); err != nil {
			back("error", "temporarily_unavailable")
			return
		} else {
			fmt.Fprintf(d.app.log, "collar: oauth: %s can now act as agent %q\n", target.Host, q["agent"])
			back("code", code)
			return
		}
	}
	fields := map[string]string{}
	for _, name := range []string{"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "resource"} {
		if value, ok := q[name]; ok {
			fields[name] = value
		}
	}
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	header.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_ = approvalPage.Execute(w, map[string]any{"Host": target.Host, "Problem": problem, "Fields": fields, "Agents": d.config.Agents})
}

// approve checks the operator's secret and that the policy admits the agent now.
func (d *oauthDoor) approve(secret, agent string) error {
	given := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(given[:], d.secret[:]) != 1 {
		return errors.New("the approval secret is wrong")
	}
	policy, err := d.app.policy.Current()
	if err != nil {
		return errors.New("the access policy is unavailable")
	}
	if _, err := policy.ActivePrincipal(agent, ""); err != nil || !slices.Contains(d.config.Agents, agent) {
		return errors.New("the policy does not admit this agent")
	}
	return nil
}

// isResource accepts the RFC 8707 resource of a request, which can be missing.
func (d *oauthDoor) isResource(resource string) bool {
	return resource == "" || resource == d.resource()
}

// exchange turns a code into a token. Any attempt uses the code up. A code that
// comes back may be stolen, so the token it gave ends as well. Exchanges run one
// at a time, so a second attempt always finds the token of the first.
func (d *oauthDoor) exchange(q map[string]string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	code := sha256.Sum256([]byte(q["code"]))
	granted, ok := d.codes.take(q["code"], func(authorization) bool { return true })
	if !ok {
		d.tokens.drop(func(issued access) bool { return issued.code == code })
		return "", errInvalidGrant
	}
	sum := sha256.Sum256([]byte(q["code_verifier"]))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if granted.client != q["client_id"] || granted.redirect != q["redirect_uri"] || !codeVerifier.MatchString(q["code_verifier"]) ||
		subtle.ConstantTimeCompare([]byte(challenge), []byte(granted.challenge)) != 1 {
		return "", errInvalidGrant
	}
	token, _, err := d.tokens.issue(granted.agent, access{granted.agent, code}, time.Duration(d.config.TokenSeconds)*time.Second)
	return token, err
}

// handleToken answers a token request.
func (d *oauthDoor) handleToken(w http.ResponseWriter, r *http.Request) {
	q, err := oauthParameters(w, r)
	switch {
	case err != nil:
		oauthError(w, http.StatusBadRequest, "invalid_request", "The form is not valid.")
		return
	case q["grant_type"] != "authorization_code":
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "Use authorization_code.")
		return
	case d.redirects(q["client_id"]) == nil:
		oauthError(w, http.StatusUnauthorized, "invalid_client", "The client_id is unknown. Register again.")
		return
	case !d.isResource(q["resource"]):
		oauthError(w, http.StatusBadRequest, "invalid_target", "The resource is not served here.")
		return
	}
	token, err := d.exchange(q)
	if errors.Is(err, errInvalidGrant) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "This agent has too many live tokens.")
		return
	}
	writeOAuth(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": d.config.TokenSeconds})
}

// handleRevoke is RFC 7009. It answers the same for a token that does not exist.
func (d *oauthDoor) handleRevoke(w http.ResponseWriter, r *http.Request) {
	q, err := oauthParameters(w, r)
	if err != nil || q["token"] == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "The form needs one token.")
		return
	}
	d.tokens.take(q["token"], func(access) bool { return true })
	w.WriteHeader(http.StatusOK)
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeOAuth(w, status, map[string]any{"error": code, "error_description": description})
}

func writeOAuth(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
