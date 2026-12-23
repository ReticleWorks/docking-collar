package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/authority"
	"github.com/ReticleWorks/docking-collar/go-connector/internal/dispatch"
	"github.com/ReticleWorks/docking-collar/go-connector/pkg/envelope"
)

type stageTimings struct {
	event                    *dispatch.Event
	members                  []dispatch.Event
	started, dispatchStarted time.Time
	Auth                     float64 `json:"auth_ms"`
	Policy                   float64 `json:"policy_ms"`
	Upstream                 float64 `json:"upstream_ms"`
	FS                       float64 `json:"fs_ms"`
	Total                    float64 `json:"total_ms"`
}
type timingKey struct{}

func elapsedMS(start time.Time) float64 { return float64(time.Since(start).Nanoseconds()) / 1e6 }
func timings(ctx context.Context) *stageTimings {
	t, _ := ctx.Value(timingKey{}).(*stageTimings)
	return t
}

type timingWriter struct {
	corsOrigin string
	http.ResponseWriter
	timing *stageTimings
	engine string
	wrote  bool
	status int
}

func (t *stageTimings) setHeaders(header http.Header, engine string) {
	header.Set("X-Connector-Front-Door", "go")
	header.Set("X-Connector-Engine", engine)
	millis := func(value float64) string {
		return strconv.FormatFloat(min(max(value, 0), 999999.999), 'f', 3, 64)
	}
	dispatch := 0.0
	if !t.dispatchStarted.IsZero() {
		dispatch = elapsedMS(t.dispatchStarted)
	}
	header.Set("X-Connector-Stage-Timings", "total_ms="+millis(elapsedMS(t.started))+
		";auth_ms="+millis(t.Auth)+";dispatch_ms="+millis(dispatch))
}

func (w *timingWriter) WriteHeader(status int) {
	if !w.wrote {
		// Set once after ReverseProxy copies headers from the session owner.
		if w.corsOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", w.corsOrigin)
			w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate, Retry-After")
		}
		if w.engine != "" {
			w.timing.setHeaders(w.Header(), w.engine)
		} else {
			// Clients already consume the JSON stages.
			w.Header().Set("X-Connector-Engine", "go")
			w.timing.Total = elapsedMS(w.timing.started)
			for _, field := range []*float64{&w.timing.Auth, &w.timing.Policy, &w.timing.Upstream, &w.timing.FS, &w.timing.Total} {
				*field = math.Round(*field*1000) / 1000
			}
			if encoded, err := json.Marshal(w.timing); err == nil {
				w.Header().Set("X-Connector-Stage-Timings", string(encoded))
			}
		}
		w.status = status
		w.wrote = status >= 200 || status == http.StatusSwitchingProtocols
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *timingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *timingWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	timing := &stageTimings{started: time.Now()}
	w = &timingWriter{ResponseWriter: w, timing: timing}
	r = r.WithContext(context.WithValue(r.Context(), timingKey{}, timing))
	actionID := envelope.NewActionID()
	if !publicMCPPath(r.URL.Path) {
		refuseHTTP(w, http.StatusNotFound, "CALL_REFUSED", actionID, false)
		return
	}
	origins := r.Header.Values("Origin")
	if !loopbackHost(r.Host) || len(origins) > 1 || (len(origins) == 1 && !s.origins[origins[0]]) {
		refuseHTTP(w, http.StatusForbidden, "CALL_REFUSED", actionID, false)
		return
	}
	loopback := directLoopback(r)
	current := s.authenticator(r.Context(), bearer(r), loopback)
	principal, err := current()
	if errors.Is(err, authority.ErrPolicy) {
		refuseHTTP(w, http.StatusServiceUnavailable, "CALL_RETRY", actionID, true)
		return
	}
	if errors.Is(err, authority.ErrSeatExpired) {
		refuseHTTP(w, 401, "SEAT_EXPIRED", actionID, false)
		return
	}
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuseHTTP(w, http.StatusUnauthorized, "CALL_REFUSED", actionID, false)
		return
	}
	if versions := r.Header.Values("MCP-Protocol-Version"); len(versions) > 1 ||
		(len(versions) == 1 && !supportedVersion(versions[0])) {
		refuseHTTP(w, http.StatusBadRequest, "CALL_REFUSED", actionID, false)
		return
	}
	if len(r.Header.Values("Mcp-Session-Id")) != 0 {
		refuseHTTP(w, http.StatusNotFound, "CALL_REFUSED", actionID, false)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		refuseHTTP(w, http.StatusMethodNotAllowed, "CALL_REFUSED", actionID, false)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		refuseHTTP(w, http.StatusUnsupportedMediaType, "CALL_REFUSED", actionID, false)
		return
	}
	jsonOK, sseOK := accepts(r.Header.Values("Accept"))
	if !jsonOK && !sseOK {
		refuseHTTP(w, http.StatusNotAcceptable, "CALL_REFUSED", actionID, false)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		refuseHTTP(w, status, "CALL_REFUSED", actionID, false)
		return
	}
	req, result := decode(body, actionID)
	if result.wire == nil {
		profile, ok := parseProfile(r.Header.Values("X-Agent-Profile"))
		if !ok {
			refuseHTTP(w, 400, "PROFILE_GRANT_REFUSED", actionID, false)
			return
		}
		ctx, current := s.dispatchContext(r.Context(), profile, principal,
			strings.EqualFold(r.Header.Get("Prefer"), "respond-async"), current, func() authenticate {
				return s.authenticator(context.Background(), bearer(r), loopback)
			})
		ctx = WithCompactDiscovery(ctx, DiscoveryCompact(r.Header.Values("X-Agent-Discovery")))
		result = s.dispatch(ctx, req, principal, current, actionID)
	}
	writeOutcome(w, result, !jsonOK)
}

func publicMCPPath(path string) bool {
	return path == "/agents/mcp" || path == "/agents/mcp/" ||
		path == "/connector/mcp" || path == "/connector/mcp/"
}

func (s *Server) dispatchContext(ctx context.Context, profile string, principal authority.Principal, async bool,
	current authenticate, detached func() authenticate) (context.Context, authenticate) {
	ctx = context.WithValue(ctx, profileKey{}, profile)
	if async {
		ctx = context.WithValue(ctx, asyncKey{}, true)
	}
	if async || isPersonal(profile) || principal.Row.PolicyProfile != "" {
		// A job can outlive the response's mutable timing record.
		current = detached()
	}
	return ctx, current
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

func loopbackHost(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && address.IsLoopback()
}

func directLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback() && len(r.Header.Values("Forwarded")) == 0 &&
		len(r.Header.Values("X-Forwarded-For")) == 0 && len(r.Header.Values("Tailscale-Funnel-Request")) == 0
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

func refuseHTTP(w http.ResponseWriter, status int, code, actionID string, retryable bool) {
	w.Header().Set(envelope.DispatchedHeader, "false")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(envelope.New(code, envelope.NotDispatched, retryable, actionID))
}

func writeOutcome(w http.ResponseWriter, result outcome, sse bool) {
	writeWire(w, result, sse, result.wire)
}
func writeWire(w http.ResponseWriter, result outcome, sse bool, wire any) {
	if result.preflight {
		w.Header().Set(envelope.DispatchedHeader, "false")
	}
	if result.wire == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	status := result.httpStatus
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Cache-Control", "no-store")
	if sse && (status == http.StatusOK || status == http.StatusAccepted) {
		data, err := json.Marshal(wire)
		if err != nil {
			http.Error(w, "response encode failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "event: message\ndata: "+string(data)+"\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(wire)
}
