package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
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
	replay   map[string]store.ReplayFacts
	analyses []store.Analysis
	statsErr error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		objs:    make(map[string]store.Object),
		crash:   make(map[string]store.CrashFacts),
		session: make(map[string]store.SessionFacts),
		replay:  make(map[string]store.ReplayFacts),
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

func (f *fakeStore) KnownETags(ctx context.Context, bucket string, keys []string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for _, o := range f.objs {
		if o.Bucket == bucket && slices.Contains(keys, o.Key) {
			out[o.Key] = o.ETag
		}
	}
	return out, nil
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

func (f *fakeStore) SaveReplayFacts(ctx context.Context, r store.ReplayFacts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replay[r.ObjectID] = r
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
			(flt.InstallID != "" && !strings.HasPrefix(o.InstallID, flt.InstallID)) ||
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

func (f *fakeStore) GetReplayFacts(ctx context.Context, id string) (store.ReplayFacts, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.replay[id]
	return r, ok, nil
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

func (f *fakeStore) ListAnalyses(ctx context.Context, id string) ([]store.Analysis, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Analysis
	for _, a := range f.analyses {
		if a.ObjectID == id {
			out = append(out, a)
		}
	}
	return out, nil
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
	const install = "0123456789abcdef0123456789abcdef"
	e.st.seed(t, store.Object{Key: "crash/0.6.100/2026-12-13/a-1.log.gz", Kind: "crash", VersionKey: "0.6.100", InstallID: install, Day: day, LastModified: lm, Status: "parsed", SizeBytes: 2048})
	e.st.seed(t, store.Object{Key: "log/0.6.100/2026-12-13/b-2.log", Kind: "log", VersionKey: "0.6.100", InstallID: install, Day: day, LastModified: lm.Add(time.Second), Status: "new", SizeBytes: 10})

	req := httptest.NewRequest(http.MethodGet, "http://review.test/", nil)
	req.Host = "review.test"
	req.AddCookie(e.srv.sessionCookie("user-1"))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// html/template escapes "+" in the signature as &#43;, so the parts are checked.
	for _, want := range []string{"crash", "log", "0.6.100", "2026-12-13", "parsed", "2.0 KiB", "01234567"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %q:\n%s", want, body)
		}
	}

	// The list shows the install's first 8 hex; filtering by them finds its rows.
	req = httptest.NewRequest(http.MethodGet, "http://review.test/?install=01234567", nil)
	req.Host = "review.test"
	req.AddCookie(e.srv.sessionCookie("user-1"))
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("install prefix: status = %d, body %q", rec.Code, rec.Body.String())
	}
	if n := strings.Count(rec.Body.String(), `<tr class="s-`); n != 2 {
		t.Fatalf("install prefix: %d rows, want 2:\n%s", n, rec.Body.String())
	}
}

// --- detail and raw -------------------------------------------------------

const crashID = "00000000-0000-4000-8000-0000000000c1"

func (e *testEnv) seedCrash(t *testing.T) string {
	t.Helper()
	o := e.st.seed(t, store.Object{
		ID: crashID, Key: "crash/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000001.log.gz",
		Kind: "crash", VersionKey: "0.6.100", InstallID: "7148ca4a7148ca4a7148ca4a7148ca4a",
		Day: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC), LastModified: e.clock.now(),
		Status: "parsed", SizeBytes: 1116, Gzip: true,
	})
	if err := e.st.SaveCrashFacts(context.Background(), store.CrashFacts{
		ObjectID: crashID, VersionBody: "0.6.99", Code: "0xC000001D", Reason: "Windows exception",
		Module: "d3d9.dll", ModuleOffset: 0x3FB124, Backtrace: []string{"a", "<no module>"},
		Registers: map[string]string{"R8": "0000000000000006"},
	}); err != nil {
		t.Fatalf("seed facts: %v", err)
	}
	if err := e.st.SaveAnalysis(context.Background(), store.Analysis{
		ObjectID: crashID, Analyzer: "rules", AnalyzerVersion: "1", Output: []byte(`{"signature":"d3d9.dll+0x3FB124"}`), Score: 1,
	}); err != nil {
		t.Fatalf("seed analysis: %v", err)
	}
	return o.ID
}

func (e *testEnv) get(t *testing.T, path string, withSession bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://review.test"+path, nil)
	req.Host = "review.test"
	if withSession {
		req.AddCookie(e.srv.sessionCookie("user-1"))
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestObjectRendersFacts(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.seedCrash(t)
	rec := e.get(t, "/object/"+id, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"0xC000001D", "d3d9.dll", "0x3FB124", "0.6.99", "R8", "0000000000000006", "rules", "no module"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %q:\n%s", want, body)
		}
	}
}

func TestReplayObjectRendersFacts(t *testing.T) {
	e := newTestEnv(t, nil)
	e.seedCrash(t)
	o := e.st.seed(t, store.Object{
		Key:  "desync/0.6.107/2026-12-21/0123456789abcdef-g42-7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000006.tsr.gz",
		Kind: "desync", VersionKey: "0.6.107", InstallID: "7148ca4a7148ca4a7148ca4a7148ca4a",
		Day: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC), LastModified: e.clock.now(),
		Status: "parsed", SizeBytes: 2048, Gzip: true,
	})
	started := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	if err := e.st.SaveReplayFacts(context.Background(), store.ReplayFacts{
		ObjectID: o.ID, Build: "0.6.107", Commit: "abc1234", StartedAt: &started,
		Frames: 1800, DesyncFrame: 1234, EndReason: 2, Winner: 255, LocalSide: 1, GameID: 7,
		MatchID: "0123456789abcdef", Chars: [2][3]int{{1, 21, 30}, {0, 2, 35}},
	}); err != nil {
		t.Fatalf("seed facts: %v", err)
	}

	rec := e.get(t, "/object/"+o.ID, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Ryu/Strider/Hulk vs None/Chun-Li/Dr. Doom", "1800", "desync frame", "1234", "abandoned", "P2",
		">0123456789abcdef<", "2026-12-21 10:00:00", "/object/" + o.ID + "/raw",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "/object/"+o.ID+"/text") {
		t.Fatalf("a replay links to the text view:\n%s", body)
	}

	rec = e.get(t, "/?kind=desync", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	list := rec.Body.String()
	if n := strings.Count(list, `<tr class="s-`); n != 1 {
		t.Fatalf("kind=desync: %d rows, want 1:\n%s", n, list)
	}
	if strings.Contains(list, "/object/"+o.ID+"/text") || !strings.Contains(list, `value="desync" selected`) {
		t.Fatalf("kind=desync list:\n%s", list)
	}
}

func TestRawServesReplayAsOctetStream(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.s3 = &fakeBucket{body: []byte("TSRP")}
	o := e.st.seed(t, store.Object{
		Key:  "crash/0.6.103/2026-12-16/b6f5b35149e936fff43b6a2642496a63-580dabdf-ec5b-4a0d-895b-bf037fda5908.tsr",
		Kind: "crashreplay", VersionKey: "0.6.103", InstallID: "b6f5b35149e936fff43b6a2642496a63",
		LastModified: e.clock.now(), Status: "parsed",
	})
	rec := e.get(t, "/object/"+o.ID+"/raw", true)
	if rec.Code != http.StatusOK || rec.Body.String() != "TSRP" {
		t.Fatalf("status = %d body = %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasSuffix(cd, `5908.tsr"`) {
		t.Fatalf("content disposition = %q", cd)
	}
}

func TestObjectNotFound(t *testing.T) {
	e := newTestEnv(t, nil)
	e.seedCrash(t)
	for _, path := range []string{"/object/00000000-0000-4000-8000-0000000000ff", "/object/not-a-uuid"} {
		if rec := e.get(t, path, true); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
	}
}

func TestRawRequiresSession(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.seedCrash(t)
	rec := e.get(t, "/object/"+id+"/raw", false)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("status = %d location = %q, want 302 /auth/login", rec.Code, rec.Header().Get("Location"))
	}
}

// fakeBucket serves bodies and can be told to fail.
type fakeBucket struct {
	body []byte
	err  error
}

func (b *fakeBucket) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if b.err != nil {
		return nil, 0, b.err
	}
	return io.NopCloser(bytes.NewReader(b.body)), int64(len(b.body)), nil
}

func (b *fakeBucket) BucketOK(ctx context.Context) error { return nil }

func TestRawServesTheStoredBody(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.s3 = &fakeBucket{body: []byte("gzipped bytes")}
	id := e.seedCrash(t)
	rec := e.get(t, "/object/"+id+"/raw", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Body.String() != "gzipped bytes" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/gzip" {
		t.Fatalf("content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".log.gz") {
		t.Fatalf("content disposition = %q", cd)
	}
}

func TestRawS3FailureIs502WithoutTheError(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.s3 = &fakeBucket{err: errors.New("dial tcp 10.0.0.1:443: i/o timeout")}
	id := e.seedCrash(t)
	rec := e.get(t, "/object/"+id+"/raw", true)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "i/o timeout") {
		t.Fatalf("the body leaks the storage error: %q", rec.Body.String())
	}
}

func TestListRejectsMalformedFilters(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, q := range []string{"/?day=yesterday", "/?before=nope"} {
		if rec := e.get(t, q, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", q, rec.Code)
		}
	}
}

func TestListFiltersByKind(t *testing.T) {
	e := newTestEnv(t, nil)
	e.seedCrash(t)
	e.st.seed(t, store.Object{Key: "log/0.6.100/2026-12-13/b-2.log", Kind: "log",
		InstallID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", VersionKey: "0.6.100",
		LastModified: e.clock.now(), Status: "parsed"})
	body := e.get(t, "/?kind=log", true).Body.String()
	if strings.Contains(body, "7148ca4a") || !strings.Contains(body, "aaaaaaaa") {
		t.Fatalf("kind filter did not narrow the list:\n%s", body)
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

func TestTextServesDecompressed(t *testing.T) {
	e := newTestEnv(t, nil)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte("Environment: Windows 10.0 build 26100\nhook init failed\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	e.srv.s3 = &fakeBucket{body: buf.Bytes()}
	id := e.seedCrash(t)

	rec := e.get(t, "/object/"+id+"/text", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Body.String(); !strings.Contains(got, "Windows 10.0 build 26100") {
		t.Fatalf("body is not decompressed: %q", got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != "inline" {
		t.Fatalf("content disposition = %q, want inline", cd)
	}

	rec = e.get(t, "/object/"+id+"/text?download=1", true)
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="`) || !strings.Contains(cd, ".log\"") {
		t.Fatalf("download disposition = %q", cd)
	}
}

func TestTextRequiresSessionAndHandlesUnknown(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.seedCrash(t)
	if rec := e.get(t, "/object/"+id+"/text", false); rec.Code != http.StatusFound {
		t.Fatalf("no session: status = %d, want 302", rec.Code)
	}
	for _, path := range []string{"/object/00000000-0000-4000-8000-0000000000ff/text", "/object/nope/text"} {
		if rec := e.get(t, path, true); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
	}
	e.srv.s3 = &fakeBucket{err: errors.New("boom")}
	if rec := e.get(t, "/object/"+id+"/text", true); rec.Code != http.StatusBadGateway {
		t.Fatalf("s3 failure: status = %d, want 502", rec.Code)
	}
}

func TestListViewLinksToText(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.seedCrash(t)
	body := e.get(t, "/", true).Body.String()
	if !strings.Contains(body, "/object/"+id+"/text") {
		t.Fatalf("list has no view link:\n%s", body)
	}
}
