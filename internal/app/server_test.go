package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/sig"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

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

func (f *fakeStore) all() []store.Rec {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.Rec, 0, len(f.order))
	for _, id := range f.order {
		out = append(out, f.rows[id])
	}
	return out
}

func (f *fakeStore) byStatus(status string) []store.Rec {
	var out []store.Rec
	for _, r := range f.all() {
		if r.Status == status {
			out = append(out, r)
		}
	}
	return out
}

// --- test environment -----------------------------------------------------

func testSecret() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

const testToken = "0123456789abcdef0123456789abcdef"

type testEnv struct {
	srv   *Server
	st    *fakeStore
	clock *testClock
	dir   string
	cfg   Config
}

func newTestEnv(t *testing.T, tweak func(*Config)) *testEnv {
	t.Helper()
	cfg := Config{
		LogsHost:         "logs.test",
		ReviewHost:       "review.test",
		SpoolDir:         t.TempDir(),
		MaxUploadBytes:   1 << 20,
		MaxSpoolBytes:    16 << 20,
		OIDCIssuer:       "https://id.test",
		OIDCClientID:     "test-client",
		OIDCRedirectURL:  "https://review.test/auth/callback",
		OIDCAllowedGroup: "tenant-timestone-admin",
		InternalAddr:     "127.0.0.1:8081",
	}
	if tweak != nil {
		tweak(&cfg)
	}
	clock := newTestClock()
	st := newFakeStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(cfg, Options{
		Ring:             sig.Ring{"2026-12": testSecret()},
		Store:            st,
		SessionKey:       []byte("0123456789abcdef0123456789abcdef"),
		InternalToken:    testToken,
		OIDCClientSecret: "client-secret",
		Now:              clock.now,
		Logger:           logger,
		UploadsPerMinute: 1000,
		UploadsPerHour:   1000,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return &testEnv{srv: srv, st: st, clock: clock, dir: cfg.SpoolDir, cfg: cfg}
}

type uploadOpts struct {
	name    string
	body    []byte
	meta    string
	kid     string
	secret  []byte
	unix    int64
	nonce   string
	raw     bool
	badSig  bool
	sizeHdr *int64
}

// signAndPost builds and sends one upload request.
func (e *testEnv) sendUpload(t *testing.T, o uploadOpts) *httptest.ResponseRecorder {
	t.Helper()
	if o.name == "" {
		o.name = "a.log"
	}
	if o.kid == "" {
		o.kid = "2026-12"
	}
	if o.secret == nil {
		o.secret = testSecret()
	}
	if o.unix == 0 {
		o.unix = e.clock.now().Unix()
	}
	if o.nonce == "" {
		o.nonce = "00112233445566778899aabbccddeeff"
	}
	size := int64(len(o.body))
	if o.sizeHdr != nil {
		size = *o.sizeHdr
	}
	sum := sha256.Sum256(o.body)
	sha := hex.EncodeToString(sum[:])
	canonical := sig.Canonical(o.kid, o.unix, o.nonce, sha, o.name, size)
	mac, ok := sig.Sign(sig.Ring{o.kid: o.secret}, o.kid, canonical)
	if !ok {
		t.Fatalf("cannot sign")
	}
	if o.badSig {
		mac[0] ^= 0xff
	}

	var body io.Reader
	contentType := "application/octet-stream"
	if !o.raw {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		if o.meta != "" {
			if err := mw.WriteField("meta", o.meta); err != nil {
				t.Fatal(err)
			}
		}
		part, err := mw.CreateFormFile("file", o.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(o.body); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		body = &buf
		contentType = mw.FormDataContentType()
	} else {
		body = bytes.NewReader(o.body)
	}

	req := httptest.NewRequest(http.MethodPost, "http://logs.test/v1/upload", body)
	req.Host = "logs.test"
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Timestone-Key", o.kid)
	req.Header.Set("X-Timestone-Time", fmt.Sprint(o.unix))
	req.Header.Set("X-Timestone-Nonce", o.nonce)
	req.Header.Set("X-Timestone-Sha256", sha)
	req.Header.Set("X-Timestone-Size", fmt.Sprint(size))
	req.Header.Set("X-Timestone-Name", url.PathEscape(o.name))
	req.Header.Set("X-Timestone-Signature", base64.StdEncoding.EncodeToString(mac))
	req.RemoteAddr = "10.0.0.5:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")

	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			n++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return n
}

// --- upload tests ---------------------------------------------------------

func TestValidMultipartUpload(t *testing.T) {
	e := newTestEnv(t, nil)
	body := []byte("line one\nline two\n")
	rec := e.sendUpload(t, uploadOpts{name: "crash.log", body: body, meta: `{"reason":"crash","version":"1.2"}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	var out uploadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	sum := sha256.Sum256(body)
	if out.Sha256 != hex.EncodeToString(sum[:]) || out.Size != int64(len(body)) || out.ID == "" {
		t.Fatalf("response = %+v", out)
	}

	rows := e.st.byStatus("spooled")
	if len(rows) != 1 {
		t.Fatalf("spooled rows = %d, want 1", len(rows))
	}
	row := rows[0]
	if row.ID != out.ID {
		t.Fatalf("row id %s != response id %s", row.ID, out.ID)
	}
	if derefStr(row.Filename) != "crash.log" || derefInt64(row.SizeBytes) != int64(len(body)) {
		t.Fatalf("row = %+v", row)
	}
	if string(row.Meta) != `{"reason":"crash","version":"1.2"}` {
		t.Fatalf("meta = %s", row.Meta)
	}
	if derefStr(row.RemoteIP) != "203.0.113.9" {
		t.Fatalf("remote ip = %q", derefStr(row.RemoteIP))
	}
	onDisk, err := readFile(e.srv.spool.Path(row.ID, "crash.log", row.ReceivedAt))
	if err != nil {
		t.Fatalf("spool file: %v", err)
	}
	if !bytes.Equal(onDisk, body) {
		t.Fatal("spooled bytes differ from the upload")
	}
	// The .incoming temp must be gone.
	if incoming := filepath.Join(e.dir, ".incoming"); countFiles(t, incoming) != 0 {
		t.Fatal("a temp file was left in .incoming")
	}
}

func TestBadSignature(t *testing.T) {
	e := newTestEnv(t, nil)
	rec := e.sendUpload(t, uploadOpts{name: "crash.log", body: []byte("x"), badSig: true})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if n := countFiles(t, e.dir); n != 0 {
		t.Fatalf("spool holds %d files after a rejected upload", n)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || derefStr(rejected[0].RejectReason) != "bad-signature" {
		t.Fatalf("rejected rows = %+v", rejected)
	}
	if derefStr(rejected[0].Filename) != "crash.log" || derefStr(rejected[0].KeyID) != "2026-12" {
		t.Fatalf("rejection row lost what was known: %+v", rejected[0])
	}
}

func TestUnknownKey(t *testing.T) {
	e := newTestEnv(t, nil)
	rec := e.sendUpload(t, uploadOpts{name: "crash.log", body: []byte("x"), kid: "1999-01", secret: testSecret()})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || derefStr(rejected[0].RejectReason) != "unknown-key" {
		t.Fatalf("rejected rows = %+v", rejected)
	}
}

func TestStaleTime(t *testing.T) {
	e := newTestEnv(t, nil)
	stale := e.clock.now().Add(-1000 * time.Second).Unix()
	rec := e.sendUpload(t, uploadOpts{name: "crash.log", body: []byte("x"), unix: stale})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || derefStr(rejected[0].RejectReason) != "bad-time" {
		t.Fatalf("rejected rows = %+v", rejected)
	}
}

func TestReusedNonce(t *testing.T) {
	e := newTestEnv(t, nil)
	nonce := "ffeeddccbbaa99887766554433221100"
	first := e.sendUpload(t, uploadOpts{name: "crash.log", body: []byte("x"), nonce: nonce})
	if first.Code != http.StatusCreated {
		t.Fatalf("first status = %d, want 201", first.Code)
	}
	second := e.sendUpload(t, uploadOpts{name: "crash.log", body: []byte("x"), nonce: nonce})
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", second.Code)
	}
	if second.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	if rows := e.st.all(); len(rows) != 1 || rows[0].Status != "spooled" {
		t.Fatalf("rows = %+v, want only the accepted one", rows)
	}
}

func TestRemoteIPIsNullWithoutForwardedFor(t *testing.T) {
	e := newTestEnv(t, nil)
	o := uploadOpts{name: "payload.exe", body: []byte("MZ")}
	req := uploadReq(t, e, o, o.body)
	req.Header.Del("X-Forwarded-For")
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", rec.Code)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || rejected[0].RemoteIP != nil {
		t.Fatalf("remote_ip = %v, want NULL", rejected[0].RemoteIP)
	}
}

func TestBadName(t *testing.T) {
	e := newTestEnv(t, nil)
	rec := e.sendUpload(t, uploadOpts{name: "payload.exe", body: []byte("MZ")})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", rec.Code)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || derefStr(rejected[0].RejectReason) != "bad-name" {
		t.Fatalf("rejected rows = %+v", rejected)
	}
}

func TestOversize(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.MaxUploadBytes = 8 })
	rec := e.sendUpload(t, uploadOpts{name: "big.log", body: bytes.Repeat([]byte("a"), 100)})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || derefStr(rejected[0].RejectReason) != "too-large" {
		t.Fatalf("rejected rows = %+v", rejected)
	}
	if n := countFiles(t, e.dir); n != 0 {
		t.Fatalf("spool holds %d files after 413", n)
	}
}

func TestRawBodyUpload(t *testing.T) {
	e := newTestEnv(t, nil)
	body := []byte("raw body, no multipart\n")
	rec := e.sendUpload(t, uploadOpts{name: "notes.txt", body: body, raw: true})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	rows := e.st.byStatus("spooled")
	if len(rows) != 1 {
		t.Fatalf("spooled rows = %d", len(rows))
	}
	if derefStr(rows[0].Filename) != "notes.txt" {
		t.Fatalf("stored name = %q", derefStr(rows[0].Filename))
	}
}

func TestDigestMismatch(t *testing.T) {
	e := newTestEnv(t, nil)
	// Declare the right size but a digest of different bytes by sending a
	// different body than the one signed.
	o := uploadOpts{name: "crash.log", body: []byte("signed bytes")}
	req := uploadReq(t, e, o, []byte("other bytes"))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	rejected := e.st.byStatus("rejected")
	if len(rejected) != 1 || derefStr(rejected[0].RejectReason) != "bad-digest" {
		t.Fatalf("rejected rows = %+v", rejected)
	}
}

// uploadReq builds a request for opts but sends alt as the body.
func uploadReq(t *testing.T, e *testEnv, o uploadOpts, alt []byte) *http.Request {
	t.Helper()
	if o.unix == 0 {
		o.unix = e.clock.now().Unix()
	}
	if o.nonce == "" {
		o.nonce = "abcdefabcdefabcdefabcdefabcdef01"
	}
	if o.kid == "" {
		o.kid = "2026-12"
	}
	sum := sha256.Sum256(o.body)
	sha := hex.EncodeToString(sum[:])
	canonical := sig.Canonical(o.kid, o.unix, o.nonce, sha, o.name, int64(len(o.body)))
	mac, _ := sig.Sign(sig.Ring{o.kid: testSecret()}, o.kid, canonical)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", o.name)
	if err != nil {
		t.Fatal(err)
	}
	part.Write(alt)
	mw.Close()

	req := httptest.NewRequest(http.MethodPost, "http://logs.test/v1/upload", &buf)
	req.Host = "logs.test"
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Timestone-Key", o.kid)
	req.Header.Set("X-Timestone-Time", fmt.Sprint(o.unix))
	req.Header.Set("X-Timestone-Nonce", o.nonce)
	req.Header.Set("X-Timestone-Sha256", sha)
	req.Header.Set("X-Timestone-Size", fmt.Sprint(len(o.body)))
	req.Header.Set("X-Timestone-Name", url.PathEscape(o.name))
	req.Header.Set("X-Timestone-Signature", base64.StdEncoding.EncodeToString(mac))
	req.RemoteAddr = "10.0.0.5:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	return req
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

	// The review host may not reach the upload endpoint either.
	req = httptest.NewRequest(http.MethodPost, "http://review.test/v1/upload", strings.NewReader("x"))
	req.Host = "review.test"
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("upload on review host: status = %d, want 421", rec.Code)
	}
}

func TestHealthzIgnoresHost(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, h := range []string{"anything.test", "logs.test"} {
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
	if rec := e.sendUpload(t, uploadOpts{name: "listed.log", body: []byte("x")}); rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d", rec.Code)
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

func TestFileForRejectedRowIs410(t *testing.T) {
	e := newTestEnv(t, nil)
	reason := "bad-signature"
	name := "rejected.log"
	rec := store.Rec{
		ID: "11111111-2222-4333-8444-555555555555", ReceivedAt: e.clock.now(),
		Filename: &name, Status: "rejected", RejectReason: &reason,
	}
	if err := e.st.Insert(context.Background(), rec); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://review.test/file/"+rec.ID, nil)
	req.Host = "review.test"
	req.AddCookie(e.srv.sessionCookie("user-1"))
	got := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(got, req)
	if got.Code != http.StatusGone {
		t.Fatalf("status = %d, want 410", got.Code)
	}
}

func TestFileServesSpool(t *testing.T) {
	e := newTestEnv(t, nil)
	body := []byte("download me\n")
	up := e.sendUpload(t, uploadOpts{name: "download.log", body: body})
	if up.Code != http.StatusCreated {
		t.Fatalf("upload status = %d", up.Code)
	}
	var out uploadResponse
	json.Unmarshal(up.Body.Bytes(), &out)

	req := httptest.NewRequest(http.MethodGet, "http://review.test/file/"+out.ID, nil)
	req.Host = "review.test"
	req.AddCookie(e.srv.sessionCookie("user-1"))
	got := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(got, req)
	if got.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", got.Code, got.Body.String())
	}
	if !bytes.Equal(got.Body.Bytes(), body) {
		t.Fatalf("body = %q", got.Body.String())
	}
	if cd := got.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="download.log"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if got.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
}

// --- internal api ---------------------------------------------------------

func (e *testEnv) internal(method, path string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1:8081"+path, body)
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Authorization", "Bearer "+testToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.srv.InternalHandler().ServeHTTP(rec, req)
	return rec
}

func TestInternalRejectsMissingBearer(t *testing.T) {
	e := newTestEnv(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/internal/v1/pending", nil)
	req.Host = "127.0.0.1:8081"
	rec := httptest.NewRecorder()
	e.srv.InternalHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestAckMarksShippedAndDropsSpool(t *testing.T) {
	e := newTestEnv(t, nil)
	body := []byte("ship me\n")
	if rec := e.sendUpload(t, uploadOpts{name: "ship.log", body: body}); rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d", rec.Code)
	}
	rows := e.st.byStatus("spooled")
	if len(rows) != 1 {
		t.Fatalf("spooled rows = %d", len(rows))
	}
	row := rows[0]
	spoolPath := e.srv.spool.Path(row.ID, "ship.log", row.ReceivedAt)

	// The blob is served to the shipper first.
	blob := e.internal(http.MethodGet, "/internal/v1/blob/"+row.ID, nil)
	if blob.Code != http.StatusOK || !bytes.Equal(blob.Body.Bytes(), body) {
		t.Fatalf("blob = %d %q", blob.Code, blob.Body.String())
	}

	ack := e.internal(http.MethodPost, "/internal/v1/ack",
		strings.NewReader(fmt.Sprintf(`{"id":%q,"ok":true}`, row.ID)))
	if ack.Code != http.StatusNoContent {
		t.Fatalf("ack status = %d, body %q", ack.Code, ack.Body.String())
	}
	got, err := e.st.Get(context.Background(), row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "shipped" || got.ObjectKey == nil || got.ShippedAt == nil {
		t.Fatalf("row after ack = %+v", got)
	}
	if !strings.HasPrefix(*got.ObjectKey, "logs/") || !strings.HasSuffix(*got.ObjectKey, "/ship.log") {
		t.Fatalf("object key = %q", *got.ObjectKey)
	}
	if n := countFiles(t, filepath.Dir(spoolPath)); n != 0 {
		t.Fatalf("spool file survived the shipped ack")
	}
	if !e.srv.spool.HasRoom(16 << 20) {
		t.Fatal("spool accounting did not drop the shipped file")
	}
}

func TestAckFailureMarksFailedAtTwelfth(t *testing.T) {
	e := newTestEnv(t, nil)
	if rec := e.sendUpload(t, uploadOpts{name: "fail.log", body: []byte("x")}); rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d", rec.Code)
	}
	row := e.st.byStatus("spooled")[0]
	for i := 0; i < store.MaxAttempts; i++ {
		ack := e.internal(http.MethodPost, "/internal/v1/ack",
			strings.NewReader(fmt.Sprintf(`{"id":%q,"ok":false,"error":"boom"}`, row.ID)))
		if ack.Code != http.StatusNoContent {
			t.Fatalf("ack %d status = %d", i+1, ack.Code)
		}
	}
	got, _ := e.st.Get(context.Background(), row.ID)
	if got.Status != "failed" || got.Attempts != store.MaxAttempts || derefStr(got.LastError) != "boom" {
		t.Fatalf("row after %d failures = %+v", store.MaxAttempts, got)
	}
	if n := e.st.byStatus("spooled"); len(n) != 0 {
		t.Fatalf("failed row is still pending: %+v", n)
	}
}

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
