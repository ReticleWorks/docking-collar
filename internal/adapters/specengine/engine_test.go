package specengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ReticleWorks/docking-collar/internal/audit"
)

type receipts struct{ states []audit.Outcome }

func (r *receipts) Reserve(context.Context, Intent, string) (bool, error) { return true, nil }

func (r *receipts) Finish(_ context.Context, _ Intent, _ string, state audit.Outcome) error {
	r.states = append(r.states, state)
	return nil
}

// A service with a credential needs HTTPS, so this test trusts the certificate
// of the test server, which no configuration can do.
func TestCredentialLeavesOnlyInItsHeader(t *testing.T) {
	const secret = "fixture-credential-value"
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/echo":
			fmt.Fprintf(w, `{"seen":%q}`, r.Header.Get("Authorization"))
		default:
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	defer web.Close()
	raw := fmt.Sprintf(`{"provider":{"id":"tasks","origin":%q,"credential":{"ref":"env:TASKS_KEY"},"credential_header":"Authorization","credential_prefix":"Bearer ",
		"bounds":{"timeout_ms":5000,"request_bytes":4096,"response_bytes":4096,"pages":1,"requests_per_minute":3}},
		"routes":[{"name":"tasks_ok","operation":"ok","description":"x","effect":"read","method":"GET","path":"/ok","input_schema":{"type":"object","properties":{},"additionalProperties":false}},
		{"name":"tasks_echo","operation":"echo","description":"x","effect":"write","method":"POST","path":"/echo","input_schema":{"type":"object","properties":{},"additionalProperties":false}}]}`, web.URL)
	catalog, err := DecodeCatalog([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	journal, granted, read := &receipts{}, true, 0
	engine, err := Compile([]Catalog{catalog}, Dependencies{
		Authorize: func(context.Context, Intent) error {
			if !granted {
				return ErrDenied
			}
			return nil
		},
		Redact:   func(raw json.RawMessage) (json.RawMessage, error) { return raw, nil },
		ValidRef: func(ref string) bool { return strings.HasPrefix(ref, "env:") },
		Secret:   func(context.Context, string) (string, error) { read++; return secret, nil },
		Journal:  journal,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.routes["tasks_ok"].provider.endpoint.client.Transport = web.Client().Transport
	call := func(name string) (string, error) {
		value, err := engine.Invoke(t.Context(), name, Call{Caller: "a", ID: "1", Arguments: json.RawMessage("{}")})
		return string(value), err
	}
	if value, err := call("tasks_ok"); err != nil || value != `{"ok":true}` {
		t.Fatalf("read: %s %v", value, err)
	}
	if value, err := call("tasks_echo"); !errors.Is(err, ErrUpstream) || value != "" {
		t.Fatalf("a reply that holds the credential: %s %v", value, err)
	}
	if len(journal.states) != 1 || journal.states[0] != audit.Observed {
		t.Fatalf("receipts: %v", journal.states)
	}
	granted = false
	if _, err := call("tasks_ok"); !errors.Is(err, ErrDenied) || read != 2 {
		t.Fatalf("a refused call read the credential %d times: %v", read, err)
	}
	granted = true
	if _, err := call("tasks_ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := call("tasks_ok"); !errors.Is(err, ErrRate) {
		t.Fatalf("the fourth request in a minute: %v", err)
	}
}

// The address check runs at connection time, because the name of a public
// service can resolve to an internal address.
func TestTransportRefusesInternalAddresses(t *testing.T) {
	web := httptest.NewServer(http.NotFoundHandler())
	defer web.Close()
	for _, private := range []bool{false, true} {
		transport := newTransport(false, private)
		defer transport.CloseIdleConnections()
		resp, err := (&http.Client{Transport: transport}).Get(web.URL)
		if err == nil {
			resp.Body.Close()
		}
		if (err == nil) != private {
			t.Errorf("allow_private %v: %v", private, err)
		}
	}
}
