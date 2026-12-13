package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	mu       sync.Mutex
	objs     map[string]store.Object
	crash    map[string]store.CrashFacts
	session  map[string]store.SessionFacts
	analyses []store.Analysis
	statsErr error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		objs:    make(map[string]store.Object),
		crash:   make(map[string]store.CrashFacts),
		session: make(map[string]store.SessionFacts),
	}
}

func (f *fakeStore) Migrate(ctx context.Context) error { return nil }

func (f *fakeStore) UpsertObject(ctx context.Context, o store.Object) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, old := range f.objs {
		if old.Bucket == o.Bucket && old.Key == o.Key {
			if old.ETag != o.ETag {
				old.Status, old.Attempts = "new", 0
			}
			old.ETag, old.SizeBytes, old.LastModified = o.ETag, o.SizeBytes, o.LastModified
			f.objs[id] = old
			return id, false, nil
		}
	}
	if o.ID == "" {
		o.ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", len(f.objs)+1)
	}
	if o.Status == "" {
		o.Status = "new"
	}
	f.objs[o.ID] = o
	return o.ID, true, nil
}

func (f *fakeStore) Due(ctx context.Context, limit int) ([]store.Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Object
	for _, o := range f.objs {
		if o.Status != "parsed" && o.Attempts < store.MaxAttempts {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastModified.Before(out[j].LastModified) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) set(id string, fn func(*store.Object)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objs[id]
	if !ok {
		return store.ErrNotFound
	}
	fn(&o)
	f.objs[id] = o
	return nil
}

func (f *fakeStore) MarkParsed(ctx context.Context, id string) error {
	return f.set(id, func(o *store.Object) { o.Status, o.LastError = "parsed", nil })
}

func (f *fakeStore) MarkFailed(ctx context.Context, id, msg string) error {
	return f.set(id, func(o *store.Object) { o.Status, o.LastError = "failed", &msg; o.Attempts++ })
}

func (f *fakeStore) SaveCrashFacts(ctx context.Context, c store.CrashFacts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.crash[c.ObjectID] = c
	return nil
}

func (f *fakeStore) SaveSessionFacts(ctx context.Context, sf store.SessionFacts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.session[sf.ObjectID] = sf
	return nil
}

func (f *fakeStore) SaveAnalysis(ctx context.Context, a store.Analysis) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.analyses = append(f.analyses, a)
	return nil
}

func (f *fakeStore) ListObjects(ctx context.Context, flt store.Filter) ([]store.Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	before := flt.Before
	if before.IsZero() {
		before = time.Now().Add(24 * time.Hour)
	}
	limit := flt.Limit
	if limit <= 0 {
		limit = 200
	}
	var out []store.Object
	for _, o := range f.objs {
		if !o.LastModified.Before(before) ||
			(flt.Kind != "" && o.Kind != flt.Kind) ||
			(flt.InstallID != "" && o.InstallID != flt.InstallID) ||
			(flt.Version != "" && o.VersionKey != flt.Version) ||
			(flt.Status != "" && o.Status != flt.Status) ||
			(!flt.Day.IsZero() && !o.Day.Equal(flt.Day)) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastModified.After(out[j].LastModified) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) GetObject(ctx context.Context, id string) (store.Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objs[id]
	if !ok {
		return store.Object{}, store.ErrNotFound
	}
	return o, nil
}

func (f *fakeStore) GetCrashFacts(ctx context.Context, id string) (store.CrashFacts, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.crash[id]
	return c, ok, nil
}

func (f *fakeStore) GetSessionFacts(ctx context.Context, id string) (store.SessionFacts, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sf, ok := f.session[id]
	return sf, ok, nil
}

func (f *fakeStore) Stats(ctx context.Context) (store.Stats, error) {
	if f.statsErr != nil {
		return store.Stats{}, f.statsErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var st store.Stats
	for _, o := range f.objs {
		st.Objects++
		switch o.Status {
		case "parsed":
			st.Parsed++
		case "failed":
			st.Failed++
		}
	}
	return st, nil
}

// seed stores an object as the loader would have indexed it.
func (f *fakeStore) seed(t *testing.T, o store.Object) store.Object {
	t.Helper()
	if o.Bucket == "" {
		o.Bucket = "timestone-logs"
	}
	id, _, err := f.UpsertObject(context.Background(), o)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	o.ID = id
	return o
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
	lm := e.clock.now()
	day := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	e.st.seed(t, store.Object{Key: "crash/0.6.100/2026-12-13/a-1.log.gz", Kind: "crash", Day: day, LastModified: lm, Status: "parsed", SizeBytes: 2048})
	e.st.seed(t, store.Object{Key: "log/0.6.100/2026-12-13/b-2.log", Kind: "log", Day: day, LastModified: lm.Add(time.Second), Status: "new", SizeBytes: 10})

	req := httptest.NewRequest(http.MethodGet, "http://review.test/", nil)
	req.Host = "review.test"
	req.AddCookie(e.srv.sessionCookie("user-1"))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"crash/0.6.100/2026-12-13/a-1.log.gz", "log/0.6.100/2026-12-13/b-2.log", "parsed", "2.0 KiB"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %q:\n%s", want, body)
		}
	}
}

// --- readiness ------------------------------------------------------------

func TestReadyzReportsDB(t *testing.T) {
	e := newTestEnv(t, nil)
	e.st.seed(t, store.Object{Key: "crash/x", Kind: "crash", LastModified: e.clock.now(), Status: "parsed"})
	req := httptest.NewRequest(http.MethodGet, "http://anything.test/readyz", nil)
	req.Host = "anything.test"
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var out readyzResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.DB != "ok" || out.Objects != 1 || out.Parsed != 1 || out.Failed != 0 {
		t.Fatalf("readyz = %+v, want db=ok objects=1 parsed=1 failed=0", out)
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

// An object-store outage must not take the surface down: only the raw-body
// links break, so readiness has to stay 200 and must answer without waiting on
// the bucket.
func TestReadyzIgnoresS3Outage(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.s3Mu.Lock()
	e.srv.s3State = "error"
	e.srv.s3Mu.Unlock()

	start := time.Now()
	req := httptest.NewRequest(http.MethodGet, "http://anything.test/readyz", nil)
	req.Host = "anything.test"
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
