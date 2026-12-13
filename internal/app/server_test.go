package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/store"
)

// --- test clock -----------------------------------------------------------

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Millisecond)
	return c.t
}

// --- fake store -----------------------------------------------------------

type fakeStore struct {
	mu        sync.Mutex
	rows      map[string]store.Rec
	order     []string
	insertErr error
	statsErr  error
}

func newFakeStore() *fakeStore {
	return &fakeStore{rows: make(map[string]store.Rec)}
}

func (f *fakeStore) Insert(ctx context.Context, r store.Rec) error {
	if f.insertErr != nil {
		return f.insertErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.rows[r.ID]; ok {
		return fmt.Errorf("fakeStore: duplicate id %s", r.ID)
	}
	f.rows[r.ID] = r
	f.order = append(f.order, r.ID)
	return nil
}

func (f *fakeStore) MarkShipped(ctx context.Context, id, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id]
	if !ok {
		return store.ErrNotFound
	}
	now := time.Now().UTC()
	r.Status, r.ObjectKey, r.ShippedAt = "shipped", &key, &now
	f.rows[id] = r
	return nil
}

func (f *fakeStore) MarkFailed(ctx context.Context, id, errMsg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id]
	if !ok {
		return store.ErrNotFound
	}
	r.Attempts++
	r.LastError = &errMsg
	if r.Attempts >= store.MaxAttempts {
		r.Status = "failed"
	}
	f.rows[id] = r
	return nil
}

func (f *fakeStore) Pending(ctx context.Context, limit int) ([]store.Rec, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Rec
	for _, id := range f.order {
		if r := f.rows[id]; r.Status == "spooled" {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeStore) Get(ctx context.Context, id string) (store.Rec, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id]
	if !ok {
		return store.Rec{}, store.ErrNotFound
	}
	return r, nil
}

func (f *fakeStore) List(ctx context.Context, before time.Time, limit int) ([]store.Rec, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Rec
	for _, id := range f.order {
		if r := f.rows[id]; r.ReceivedAt.Before(before) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ReceivedAt.After(out[j].ReceivedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) Stats(ctx context.Context) (int, int, error) {
	if f.statsErr != nil {
		return 0, 0, f.statsErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	pending, shipped := 0, 0
	for _, r := range f.rows {
		switch r.Status {
		case "spooled":
			pending++
		case "shipped":
			shipped++
		}
	}
	return pending, shipped, nil
}

// --- test environment -----------------------------------------------------

type testEnv struct {
	srv   *Server
	st    *fakeStore
	clock *testClock
	cfg   Config
}

func newTestEnv(t *testing.T, tweak func(*Config)) *testEnv {
	t.Helper()
	cfg := Config{
		ReviewHost:       "review.test",
		OIDCIssuer:       "https://id.test",
		OIDCClientID:     "test-client",
		OIDCRedirectURL:  "https://review.test/auth/callback",
		OIDCAllowedGroup: "tenant-timestone-admin",
	}
	if tweak != nil {
		tweak(&cfg)
	}
	clock := newTestClock()
	st := newFakeStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(cfg, Options{
		Store:            st,
		SessionKey:       []byte("0123456789abcdef0123456789abcdef"),
		OIDCClientSecret: "client-secret",
		Now:              clock.now,
		Logger:           logger,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return &testEnv{srv: srv, st: st, clock: clock, cfg: cfg}
}

// --- review tests ---------------------------------------------------------

func TestReviewRequiresSession(t *testing.T) {
	e := newTestEnv(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://review.test/", nil)
	req.Host = "review.test"
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/auth/login" {
		t.Fatalf("redirect = %q, want /auth/login", loc)
	}
}

func TestWrongHost(t *testing.T) {
	e := newTestEnv(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://wrong.test/", nil)
	req.Host = "wrong.test"
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want 421", rec.Code)
	}
}

func TestHealthzIgnoresHost(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, h := range []string{"anything.test", "review.test"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+h+"/healthz", nil)
		req.Host = h
		rec := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("host %s: status = %d", h, rec.Code)
		}
	}
}

func TestReviewListsRows(t *testing.T) {
	e := newTestEnv(t, nil)
	name, size := "listed.log", int64(1)
	if err := e.st.Insert(context.Background(), store.Rec{
		ID: "6f1c2d3e-0000-4000-8000-000000000001", ReceivedAt: e.clock.now(),
		Filename: &name, SizeBytes: &size, Status: "spooled",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	before := e.clock.now().Add(time.Hour).Format(time.RFC3339)
	req := httptest.NewRequest(http.MethodGet, "http://review.test/?before="+url.QueryEscape(before), nil)
	req.Host = "review.test"
	req.AddCookie(e.srv.sessionCookie("user-1"))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "listed.log") || !strings.Contains(rec.Body.String(), "spooled") {
		t.Fatalf("page does not list the upload:\n%s", rec.Body.String())
	}
}

// --- readiness ------------------------------------------------------------

func TestReadyzReportsDB(t *testing.T) {
	e := newTestEnv(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://logs.test/readyz", nil)
	req.Host = "logs.test"
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var out readyzResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.DB != "ok" {
		t.Fatalf("db = %q", out.DB)
	}
	if out.S3 != "unknown" {
		t.Fatalf("s3 = %q (no client, so the background check never ran)", out.S3)
	}

	e.st.statsErr = fmt.Errorf("down")
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status with a broken db = %d, want 503", rec.Code)
	}
}

// An object-store outage must not take the surface down: uploads keep spooling
// and the shipper retries, so readiness has to stay 200 and must answer without
// waiting for the tunnel.
func TestReadyzIgnoresS3Outage(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.s3Mu.Lock()
	e.srv.s3State = "error"
	e.srv.s3Mu.Unlock()

	start := time.Now()
	req := httptest.NewRequest(http.MethodGet, "http://logs.test/readyz", nil)
	req.Host = "logs.test"
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("readyz took %s; it must not probe the object store inline", elapsed)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d with s3 down, want 200", rec.Code)
	}
	var out readyzResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.DB != "ok" || out.S3 != "error" {
		t.Fatalf("db=%q s3=%q, want db=ok s3=error", out.DB, out.S3)
	}
}
