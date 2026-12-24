package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ReticleWorks/docking-collar/internal/authority"
	"github.com/ReticleWorks/docking-collar/internal/envelope"
)

// EndpointPath is the MCP endpoint of the HTTP listener.
const EndpointPath = "/connector/mcp"

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actionID := envelope.NewActionID()
	refuse := func(status int, message string) {
		Refuse(w, status, envelope.New("CALL_REFUSED", envelope.NotDispatched, false, actionID), message)
	}
	// A browser page on another site can reach a local listener. The Host and
	// Origin checks refuse it before the bearer is read.
	if !s.allowedHost(r.Host) {
		refuse(http.StatusForbidden, "The Host header is not a loopback address or a name in allowed_hosts.")
		return
	}
	if strings.TrimSuffix(r.URL.Path, "/") != EndpointPath {
		if _, pattern := s.Routes.Handler(r); pattern != "" {
			s.Routes.ServeHTTP(w, r)
			return
		}
		refuse(http.StatusNotFound, "The MCP endpoint is "+EndpointPath+".")
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) > 1 || len(origins) == 1 && !s.origins[origins[0]] {
		refuse(http.StatusForbidden, "The Origin header is not in allowed_origins.")
		return
	} else if len(origins) == 1 {
		w.Header().Set("Access-Control-Allow-Origin", origins[0])
		w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, "+envelope.DispatchedHeader)
		w.Header().Set("Vary", "Origin")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Set("Access-Control-Allow-Methods", "POST")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, MCP-Protocol-Version, X-Agent-Profile, X-Agent-Discovery")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	current := s.authenticator(bearer(r), directLoopback(r))
	principal, err := current()
	if errors.Is(err, authority.ErrPolicy) {
		Refuse(w, http.StatusServiceUnavailable, envelope.New("CALL_RETRY", envelope.NotDispatched, true, actionID), "The access policy is unavailable. The server log names the cause.")
		return
	}
	if err != nil {
		w.Header().Set("WWW-Authenticate", s.Challenge)
		refuse(http.StatusUnauthorized, "The bearer is missing, inactive, unknown or not accepted from this network.")
		return
	}
	if versions := r.Header.Values("MCP-Protocol-Version"); len(versions) > 1 ||
		(len(versions) == 1 && !supportedVersion(versions[0])) {
		refuse(http.StatusBadRequest, "Unsupported MCP-Protocol-Version.")
		return
	}
	if len(r.Header.Values("Mcp-Session-Id")) != 0 {
		refuse(http.StatusNotFound, "This server is stateless and issues no MCP session.")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		refuse(http.StatusMethodNotAllowed, "Send MCP messages with POST.")
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		refuse(http.StatusUnsupportedMediaType, "Content-Type must be application/json.")
		return
	}
	jsonOK, sseOK := accepts(r.Header.Values("Accept"))
	if !jsonOK && !sseOK {
		refuse(http.StatusNotAcceptable, "Accept must allow application/json or text/event-stream.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		refuse(status, "The request body is unreadable or larger than 1 MiB.")
		return
	}
	req, result := decode(body, actionID)
	if result.wire == nil {
		profile, ok := parseProfile(r.Header.Values("X-Agent-Profile"))
		if !ok {
			refuse(http.StatusBadRequest, "X-Agent-Profile must combine core, files and messaging.")
			return
		}
		ctx := context.WithValue(context.WithValue(r.Context(), profileKey{}, profile), baseKey{}, baseURL(r))
		ctx, cancel := context.WithTimeout(ctx, CallTimeout)
		defer cancel()
		result = s.dispatch(WithCompact(ctx, s.wantsCompact(r)), req, principal, current, actionID)
	}
	writeOutcome(w, result, !jsonOK)
}

type baseKey struct{}

// BaseURL is the address the HTTP client of this call used, without a path.
func BaseURL(ctx context.Context) string { base, _ := ctx.Value(baseKey{}).(string); return base }

// baseURL trusts the Host header, which allowedHost has checked. Any name but
// loopback leads through a proxy, which speaks HTTPS.
func baseURL(r *http.Request) string {
	if authority.IsLoopback(hostName(r.Host)) {
		return "http://" + r.Host
	}
	return "https://" + r.Host
}

func (s *Server) wantsCompact(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Agent-Discovery"))) {
	case "compact", "lazy":
		return true
	case "":
		return s.CompactByDefault
	}
	return false
}

func bearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

func hostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// allowedHost defeats DNS rebinding: a page's own host name never matches.
func (s *Server) allowedHost(host string) bool {
	return authority.IsLoopback(hostName(host)) || s.hosts[hostName(host)]
}

// directLoopback reports a connection from this machine that no proxy marked
// as forwarded. Only such a caller can use a loopback key.
func directLoopback(r *http.Request) bool {
	address, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !address.Addr().Unmap().IsLoopback() || !authority.IsLoopback(hostName(r.Host)) {
		return false
	}
	for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-Ip", "Cf-Connecting-Ip", "Tailscale-Funnel-Request"} {
		if len(r.Header.Values(header)) != 0 {
			return false
		}
	}
	return true
}

func accepts(values []string) (jsonOK, sseOK bool) {
	if len(values) == 0 {
		return true, false
	}
	for _, line := range values {
		for part := range strings.SplitSeq(line, ",") {
			kind, params, err := mime.ParseMediaType(part)
			if err != nil {
				continue
			}
			if q := params["q"]; q != "" {
				value, err := strconv.ParseFloat(q, 64)
				if err != nil || !(value > 0 && value <= 1) {
					continue
				}
			}
			switch kind {
			case "application/json", "application/*", "*/*":
				jsonOK = true
			case "text/event-stream", "text/*":
				sseOK = true
			}
		}
	}
	return jsonOK, sseOK
}

// Refuse answers an HTTP request with a problem instead of a result.
func Refuse(w http.ResponseWriter, status int, problem envelope.Envelope, message string) {
	problem.Error.Message = message
	if problem.Error.Certainty == envelope.NotDispatched {
		w.Header().Set(envelope.DispatchedHeader, "false")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem)
}

func writeOutcome(w http.ResponseWriter, result outcome, sse bool) {
	if result.wire == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	data, err := json.Marshal(result.wire)
	if err != nil {
		http.Error(w, "response encode failed", http.StatusInternalServerError)
		return
	}
	if result.preflight {
		w.Header().Set(envelope.DispatchedHeader, "false")
	}
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if result.httpStatus != 0 {
		status, sse = result.httpStatus, false
	}
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
		data = []byte("event: message\ndata: " + string(data) + "\n\n")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
