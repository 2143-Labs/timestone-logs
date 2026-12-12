package ship

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/s3"
)

// --- internal API stub ----------------------------------------------------

type ackRecord struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

type internalStub struct {
	mu    sync.Mutex
	token string
	blob  []byte
	items map[string]*pendingItem
	order []string
	acks  []ackRecord
}

func newInternalStub(token string, blob []byte) *internalStub {
	item := &pendingItem{
		ID:         "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		Name:       "crash.log",
		ReceivedAt: time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC),
		Size:       int64(len(blob)),
	}
	return &internalStub{
		token: token,
		blob:  blob,
		items: map[string]*pendingItem{item.ID: item},
		order: []string{item.ID},
	}
}

func (s *internalStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/pending":
		s.mu.Lock()
		out := make([]pendingItem, 0, len(s.order))
		for _, id := range s.order {
			if it, ok := s.items[id]; ok {
				out = append(out, *it)
			}
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/internal/v1/blob/"):
		id := strings.TrimPrefix(r.URL.Path, "/internal/v1/blob/")
		s.mu.Lock()
		_, ok := s.items[id]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(s.blob)))
		w.Write(s.blob)

	case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/ack":
		var ack ackRecord
		if err := json.NewDecoder(r.Body).Decode(&ack); err != nil {
			http.Error(w, "bad ack", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.acks = append(s.acks, ack)
		if ack.OK {
			delete(s.items, ack.ID)
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		http.NotFound(w, r)
	}
}

func (s *internalStub) allAcks() []ackRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ackRecord(nil), s.acks...)
}

func (s *internalStub) shipped() bool {
	for _, a := range s.allAcks() {
		if a.OK {
			return true
		}
	}
	return false
}

// --- S3 stub --------------------------------------------------------------

type s3Stub struct {
	mu        sync.Mutex
	bucket    string
	objects   map[string][]byte
	putCalls  int
	failPuts  int
	headDelta int64
}

func newS3Stub(bucket string) *s3Stub {
	return &s3Stub{bucket: bucket, objects: make(map[string][]byte)}
}

func (s *s3Stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	prefix := "/" + s.bucket + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, prefix)

	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.putCalls++
		if s.failPuts > 0 {
			s.failPuts--
			s.mu.Unlock()
			http.Error(w, "injected failure", http.StatusInternalServerError)
			return
		}
		s.objects[key] = body
		s.mu.Unlock()
		w.Header().Set("ETag", `"abc"`)
		w.WriteHeader(http.StatusOK)

	case http.MethodHead:
		s.mu.Lock()
		body, ok := s.objects[key]
		delta := s.headDelta
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(int64(len(body))+delta, 10))
		w.Header().Set("ETag", `"abc"`)
		w.WriteHeader(http.StatusOK)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *s3Stub) putCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putCalls
}

func (s *s3Stub) object(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.objects[key]
	return b, ok
}

// --- helpers --------------------------------------------------------------

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestShipper(t *testing.T, internalURL, s3URL, token, bucket string) *Shipper {
	t.Helper()
	cli, err := s3.New(context.Background(), s3URL, "us-east-1", "access", "secret", bucket)
	if err != nil {
		t.Fatalf("s3.New: %v", err)
	}
	sh, err := New(Config{
		InternalURL: internalURL,
		Token:       token,
		S3:          cli,
		Poll:        5 * time.Millisecond,
		RetryBase:   5 * time.Millisecond,
		RetryMax:    20 * time.Millisecond,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("ship.New: %v", err)
	}
	return sh
}

// --- tests ----------------------------------------------------------------

func TestStepShipsOneRow(t *testing.T) {
	blob := []byte("line one\nline two\n")
	api := newInternalStub("tok", blob)
	apiSrv := httptest.NewServer(api)
	defer apiSrv.Close()
	store := newS3Stub("timestone-logs")
	s3Srv := httptest.NewServer(store)
	defer s3Srv.Close()

	sh := newTestShipper(t, apiSrv.URL, s3Srv.URL, "tok", "timestone-logs")
	if err := sh.Step(context.Background()); err != nil {
		t.Fatalf("Step: %v", err)
	}

	acks := api.allAcks()
	if len(acks) != 1 || !acks[0].OK {
		t.Fatalf("acks = %+v, want one ok", acks)
	}
	if store.putCount() != 1 {
		t.Fatalf("PUT calls = %d, want 1", store.putCount())
	}
	key := s3.ObjectKey(time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC), "crash.log")
	stored, ok := store.object(key)
	if !ok {
		t.Fatalf("object %q not in the stub", key)
	}
	if string(stored) != string(blob) {
		t.Fatalf("stored %q, want %q", stored, blob)
	}
}

func TestStepRetriesTransientFailureThenSucceeds(t *testing.T) {
	blob := []byte("retry me\n")
	api := newInternalStub("tok", blob)
	apiSrv := httptest.NewServer(api)
	defer apiSrv.Close()
	store := newS3Stub("timestone-logs")
	store.failPuts = 2
	s3Srv := httptest.NewServer(store)
	defer s3Srv.Close()

	sh := newTestShipper(t, apiSrv.URL, s3Srv.URL, "tok", "timestone-logs")
	ctx := context.Background()
	deadline := time.Now().Add(2 * time.Second)
	for !api.shipped() && time.Now().Before(deadline) {
		if err := sh.Step(ctx); err != nil {
			t.Fatalf("Step: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	acks := api.allAcks()
	var failed, ok int
	for _, a := range acks {
		if a.OK {
			ok++
		} else {
			failed++
		}
	}
	if ok != 1 || failed != 2 {
		t.Fatalf("acks = %+v, want 2 failed then 1 ok", acks)
	}
	if store.putCount() != 3 {
		t.Fatalf("PUT calls = %d, want 3 (two injected 500s, then one success)", store.putCount())
	}
	if _, found := store.object("logs/2026/12/12/crash.log"); !found {
		t.Fatal("object not stored under logs/2026/12/12/crash.log")
	}
}

func TestStepFailsWhenHeadSizeDiffers(t *testing.T) {
	blob := []byte("size check\n")
	api := newInternalStub("tok", blob)
	apiSrv := httptest.NewServer(api)
	defer apiSrv.Close()
	store := newS3Stub("timestone-logs")
	store.headDelta = 7
	s3Srv := httptest.NewServer(store)
	defer s3Srv.Close()

	sh := newTestShipper(t, apiSrv.URL, s3Srv.URL, "tok", "timestone-logs")
	if err := sh.Step(context.Background()); err != nil {
		t.Fatalf("Step: %v", err)
	}
	acks := api.allAcks()
	if len(acks) != 1 || acks[0].OK {
		t.Fatalf("acks = %+v, want one failure", acks)
	}
	if !strings.Contains(acks[0].Error, "expected") {
		t.Fatalf("ack error = %q", acks[0].Error)
	}
}

func TestUnchangedBackoffIntervals(t *testing.T) {
	sh, err := New(Config{InternalURL: "http://x", Token: "t", S3: &s3.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
		80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second}
	for i, w := range want {
		if got := sh.backoff(i + 1); got != w {
			t.Fatalf("backoff(%d) = %v, want %v", i+1, got, w)
		}
	}
}

func TestRejectedTokenIsFatal(t *testing.T) {
	api := newInternalStub("right-token", []byte("x"))
	apiSrv := httptest.NewServer(api)
	defer apiSrv.Close()
	store := newS3Stub("timestone-logs")
	s3Srv := httptest.NewServer(store)
	defer s3Srv.Close()

	sh := newTestShipper(t, apiSrv.URL, s3Srv.URL, "wrong-token", "timestone-logs")
	if err := sh.Step(context.Background()); err != ErrUnauthorized {
		t.Fatalf("Step = %v, want ErrUnauthorized", err)
	}
}

func TestLoadEnvNamesMissingVariables(t *testing.T) {
	for _, k := range []string{"INTERNAL_URL", "INTERNAL_TOKEN", "S3_ENDPOINT", "S3_BUCKET", "S3_REGION", "S3_ACCESS_KEY", "S3_SECRET_KEY", "POLL"} {
		t.Setenv(k, "")
	}
	_, err := LoadEnv()
	if err == nil {
		t.Fatal("LoadEnv accepted an empty environment")
	}
	for _, k := range []string{"INTERNAL_URL", "POLL", "S3_SECRET_KEY"} {
		if !strings.Contains(err.Error(), k) {
			t.Fatalf("error %q does not name %s", err, k)
		}
	}

	t.Setenv("INTERNAL_URL", "http://127.0.0.1:8081")
	t.Setenv("INTERNAL_TOKEN", "tok")
	t.Setenv("S3_ENDPOINT", "http://192.168.6.31:8333")
	t.Setenv("S3_BUCKET", "timestone-logs")
	t.Setenv("S3_REGION", "us-east-1")
	t.Setenv("S3_ACCESS_KEY", "a")
	t.Setenv("S3_SECRET_KEY", "b")
	t.Setenv("POLL", "5s")
	env, err := LoadEnv()
	if err != nil {
		t.Fatalf("LoadEnv: %v", err)
	}
	if env.Poll != 5*time.Second || env.Bucket != "timestone-logs" {
		t.Fatalf("env = %+v", env)
	}
}
