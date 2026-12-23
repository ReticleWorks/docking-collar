package tracks

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/ReticleWorks/docking-collar/go-connector/internal/httpcontrol/transfers/nfc"
)

var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ErrTransfer = errors.New("transfer admission refused")

// TransferAdmission rechecks the credential, actor, receiver network, and live
// grants. A transfer URL handler must use its trusted network observation here.
type TransferAdmission func(context.Context, Caller, Target) error

// TransferStore connects validated MCP session requests to the durable HTTP
// transport. Without a store, the engine uses its in-process protocol.
type TransferStore interface {
	OpenUpload(context.Context, Caller, string, string, string, string, string, time.Time) (map[string]any, error)
	UploadStatus(context.Context, Caller, string, string, bool) (map[string]any, error)
	StageDownload(context.Context, Caller, string, map[string]string, []TransferFile, time.Duration) (map[string]any, error)
}

type TransferFile struct {
	Path string
	Data []byte
}

type Transfers struct {
	Store                        TransferStore
	mu                           sync.Mutex
	uploadOrigin, downloadOrigin string
	key                          []byte
	admit                        TransferAdmission
	sessions                     map[string]*transferSession
}

type manifestEntry struct {
	Path string `json:"path"`
	SHA  string `json:"sha256"`
	Size int64  `json:"size"`
}

type transferSession struct {
	id, track, rel, manifest, state string
	caller                          Caller
	expires                         time.Time
	public                          map[string]string
	proofs                          map[string]bool
	download                        []manifestEntry
	data                            [][]byte
	delivery                        []downloadState
}

type downloadState struct {
	position, resumeFrom             int
	busy, interrupted, resumed, done bool
}

func (e *Engine) transfer(ctx context.Context, c Caller, r Route, j *Jail, raw json.RawMessage) (any, error) {
	t := e.cfg.Transfers
	if t == nil {
		return nil, errors.New("transfer session store unavailable")
	}
	now := e.cfg.Now()
	if r.Verb == "upload_session_status" || r.Verb == "upload_session_close" {
		var a struct {
			ID     string `json:"session_id"`
			Offset int    `json:"offset"`
			Limit  int    `json:"limit"`
		}
		if err := Decode(raw, &a, []string{"session_id"}, "offset", "limit"); err != nil {
			return nil, err
		}
		if a.Offset < 0 || a.Limit < 0 || a.Limit > 200 {
			return nil, errors.New("invalid transfer page")
		}
		if t.Store != nil {
			return t.Store.UploadStatus(ctx, c, r.Track, a.ID, r.Verb == "upload_session_close")
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		s := t.sessions[a.ID]
		if s == nil || s.caller.Actor != c.Actor || s.track != r.Track || s.public != nil {
			return nil, ErrTransfer
		}
		if !now.Before(s.expires) && s.state == "open" {
			s.state = "expired"
		}
		if r.Verb == "upload_session_close" && s.state == "open" {
			s.state = "closed"
		}
		return s.metadata(), nil
	}
	s := &transferSession{id: identifier(), track: r.Track, caller: c, state: "open"}
	if r.Mode == TransferWrite {
		a := struct {
			Path     string `json:"path"`
			Manifest string `json:"manifest_sha256"`
			TTL      int    `json:"ttl_seconds"`
		}{TTL: 900}
		if err := Decode(raw, &a, []string{"path", "manifest_sha256"}, "ttl_seconds"); err != nil {
			return nil, err
		}
		if !sha256Hex.MatchString(a.Manifest) || a.TTL < 60 || a.TTL > 3600 {
			return nil, ErrTransfer
		}
		target := Route{r.Track, r.Verb, Write}
		rel, err := e.target(ctx, c, target, a.Path)
		if err != nil {
			return nil, err
		}
		info, err := j.LstatDirect(rel)
		if err != nil || !info.IsDir() {
			return nil, ErrTransfer
		}
		if err = t.admit(ctx, c, Target{r, rel}); err != nil {
			return nil, ErrTransfer
		}
		s.rel, s.manifest, s.expires = rel, a.Manifest, now.Add(time.Duration(a.TTL)*time.Second)
		if t.Store != nil {
			return t.Store.OpenUpload(ctx, c, s.id, t.token(s), r.Track, rel, s.manifest, s.expires)
		}
	} else {
		a := struct {
			Manifest []manifestEntry   `json:"manifest"`
			Key      map[string]string `json:"public_jwk"`
			TTL      int               `json:"ttl_seconds"`
		}{TTL: 900}
		if err := Decode(raw, &a, []string{"manifest", "public_jwk"}, "ttl_seconds"); err != nil {
			return nil, err
		}
		if _, ok := publicKey(a.Key); !ok || len(a.Manifest) == 0 || len(a.Manifest) > 64 || a.TTL < 1 || a.TTL > 900 {
			return nil, ErrTransfer
		}
		s.public, s.download, s.expires, s.proofs = a.Key, a.Manifest, now.Add(time.Duration(a.TTL)*time.Second), map[string]bool{}
		seen := map[string]bool{}
		remaining := int64(32 << 20)
		for _, item := range a.Manifest {
			rel, err := e.target(ctx, c, Route{r.Track, "read_binary", Read}, item.Path)
			fold := nfc.Key(rel)
			if err != nil || rel != item.Path || !sha256Hex.MatchString(item.SHA) || item.Size < 0 || item.Size > remaining || seen[fold] {
				return nil, ErrTransfer
			}
			if err = t.admit(ctx, c, Target{r, rel}); err != nil {
				return nil, ErrTransfer
			}
			seen[fold] = true
			info, err := j.LstatDirect(rel)
			if err != nil || !info.Mode().IsRegular() || info.Size() != item.Size {
				return nil, ErrTransfer
			}
			img, err := snapshot(ctx, j, rel)
			if err != nil || img.info == nil || !osSame(info, img.info) || int64(len(img.data)) != item.Size || img.digest() != item.SHA {
				return nil, ErrTransfer
			}
			s.data = append(s.data, bytes.Clone(img.data))
			remaining -= item.Size
		}
		if t.Store != nil {
			files := make([]TransferFile, len(s.data))
			for i, data := range s.data {
				files[i] = TransferFile{Path: a.Manifest[i].Path, Data: data}
			}
			return t.Store.StageDownload(ctx, c, r.Track, a.Key, files, time.Duration(a.TTL)*time.Second)
		}
		s.delivery = make([]downloadState, len(s.data))
		manifest, _ := json.Marshal(a.Manifest)
		s.id += "." + digest(manifest)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	active, retained := 0, 0
	for id, row := range t.sessions {
		if now.Sub(row.expires) > time.Hour {
			delete(t.sessions, id)
			continue
		}
		if !now.Before(row.expires) {
			row.data = nil
			continue
		}
		if row.state == "open" && row.caller.Actor == c.Actor {
			active++
		}
		for _, data := range row.data {
			retained += len(data)
		}
	}
	for _, data := range s.data {
		retained += len(data)
	}
	if active >= 4 || len(t.sessions) >= 128 || retained > 256<<20 {
		return nil, errors.New("transfer session capacity reached")
	}
	t.sessions[s.id] = s
	result := s.metadata()
	if s.public != nil {
		result["url_base"] = t.downloadOrigin + "/" + s.id
	} else {
		result["url_base"] = t.uploadOrigin + "/" + s.id
		result["token"] = t.token(s)
	}
	return result, nil
}

func osSame(a, b interface{ Sys() any }) bool {
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Nlink == 1 && y.Nlink == 1 && x.Dev == y.Dev && x.Ino == y.Ino
}

func (s *transferSession) metadata() map[string]any {
	return map[string]any{"session_id": s.id, "track": s.track, "destination": s.track + ":" + s.rel,
		"manifest_sha256": s.manifest, "state": s.state, "expires_at": s.expires}
}

func (t *Transfers) token(s *transferSession) string {
	h := hmac.New(sha256.New, t.key)
	h.Write([]byte("upload:" + s.id))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func publicKey(jwk map[string]string) (ed25519.PublicKey, bool) {
	x, err := base64.RawURLEncoding.Strict().DecodeString(jwk["x"])
	return x, len(jwk) == 3 && jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519" && err == nil && len(x) == ed25519.PublicKeySize
}
