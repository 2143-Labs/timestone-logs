// Package app is the HTTP service: the Pocket ID review UI over the crash and
// session logs indexed from R2.
package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/s3"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

// Options carries the runtime dependencies. Loaded files and limits have
// defaults, so a test can build a Server from a Config plus a fake Store.
type Options struct {
	Store            store.Store
	S3               *s3.Client
	SessionKey       []byte
	OIDCClientSecret string
	Now              func() time.Time
	Logger           *slog.Logger
}

// Server wires the configuration to the handlers.
type Server struct {
	cfg Config

	sessionKey []byte
	oidcSecret string
	st         store.Store
	s3         *s3.Client
	oidc       *oidcProvider
	log        *slog.Logger
	now        func() time.Time

	// Cached background S3 status, so a request never waits on the tunnel.
	s3Mu    sync.RWMutex
	s3State string
}

// NewServer builds the service, reading the secret files named by the config
// when Options does not already carry them.
func NewServer(cfg Config, opt Options) (*Server, error) {
	if opt.Store == nil {
		return nil, fmt.Errorf("app: a store is required")
	}
	s := &Server{
		cfg:  cfg,
		st:   opt.Store,
		s3:   opt.S3,
		now:  opt.Now,
		log:  opt.Logger,
		oidc: &oidcProvider{issuer: cfg.OIDCIssuer, httpc: &http.Client{Timeout: 15 * time.Second}},
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}

	sessionKey := opt.SessionKey
	if len(sessionKey) == 0 {
		key, err := readBase64File(cfg.SessionKeyFile)
		if err != nil {
			return nil, err
		}
		sessionKey = key
	}
	if len(sessionKey) < 32 {
		return nil, fmt.Errorf("app: SESSION_KEY_FILE holds %d bytes, want at least 32", len(sessionKey))
	}
	s.sessionKey = sessionKey

	secret := opt.OIDCClientSecret
	if secret == "" {
		sec, err := readTrimmedFile(cfg.OIDCClientSecretFile)
		if err != nil {
			return nil, err
		}
		secret = sec
	}
	if secret == "" {
		return nil, fmt.Errorf("app: OIDC_CLIENT_SECRET_FILE is empty")
	}
	s.oidcSecret = secret

	return s, nil
}

func readBase64File(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("app: read %s: %w", path, err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("app: %s is not base64: %w", path, err)
	}
	return key, nil
}

func readTrimmedFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("app: read %s: %w", path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// Handler is the public listener: the review host and the health endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Health endpoints answer on any Host.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	reviewHost := func(h http.HandlerFunc) http.HandlerFunc {
		return requireHosts([]string{s.cfg.ReviewHost}, h)
	}

	mux.HandleFunc("GET /", reviewHost(s.handleReview))
	mux.HandleFunc("GET /file/{id}", reviewHost(s.handleFile))
	mux.HandleFunc("GET /auth/login", reviewHost(s.handleLogin))
	mux.HandleFunc("GET /auth/callback", reviewHost(s.handleCallback))
	mux.HandleFunc("POST /auth/logout", reviewHost(s.handleLogout))
	return mux
}

// requireHosts answers 421 when the Host header names something this route does
// not serve. Every route but the health endpoints is wrapped in it.
func requireHosts(hosts []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, want := range hosts {
			if equalHost(r.Host, want) {
				next(w, r)
				return
			}
		}
		http.Error(w, "421 misdirected request", http.StatusMisdirectedRequest)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

type readyzResponse struct {
	DB         string `json:"db"`
	S3         string `json:"s3"`
	Pending    int    `json:"pending"`
	Shipped24h int    `json:"shipped24h"`
}

// handleReadyz reports the DB (the hard dependency) and, best effort, S3.
// 503 only when the database is unreachable: without it nothing can be stored.
//
// S3 is deliberately NOT probed here. An object-store outage is a normal state
// this service is built for: uploads keep spooling to the PVC, the reviews page
// keeps working, and the ship sidecar retries until SeaweedFS is back. Probing
// it inline also made the probe exceed its deadline (a TCP connect to an
// unreachable host blocks for the whole dial timeout while the kubelet gives a
// probe one second), which marked a healthy pod NotReady and took the whole
// surface down with it. The field reports the cached background check instead.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	out := readyzResponse{DB: "ok", S3: s.s3Status()}
	pending, shipped, err := s.st.Stats(ctx)
	if err != nil {
		out.DB = "error"
		s.log.Warn("readyz: database check failed", "error", err)
	} else {
		out.Pending, out.Shipped24h = pending, shipped
	}

	w.Header().Set("Content-Type", "application/json")
	if out.DB != "ok" {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// s3Status returns the cached result of the background bucket check: "ok",
// "error", or "unknown" before the first check completes.
func (s *Server) s3Status() string {
	s.s3Mu.RLock()
	defer s.s3Mu.RUnlock()
	if s.s3State == "" {
		return "unknown"
	}
	return s.s3State
}

// WatchS3 refreshes the cached bucket status until ctx is cancelled. It never
// blocks a request, and it logs a state change once rather than every cycle.
func (s *Server) WatchS3(ctx context.Context, every time.Duration) {
	if s.s3 == nil {
		return
	}
	check := func() {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		state, err := "ok", s.s3.BucketOK(cctx)
		if err != nil {
			state = "error"
			s.log.Warn("s3 unreachable; uploads spool and ship retries", "error", err)
		}
		s.s3Mu.Lock()
		changed := s.s3State != state
		s.s3State = state
		s.s3Mu.Unlock()
		if changed && state == "ok" {
			s.log.Info("s3 reachable again")
		}
	}
	check()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}
