package loader

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/2143-Labs/timestone-logs/internal/store"
)

func TestHTTPModelPostsFactsAndStoresTheAnswer(t *testing.T) {
	var got modelRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"label":"driver crash","score":0.75,"notes":"d3d9 fault"}`)
	}))
	defer srv.Close()

	crash := &store.CrashFacts{Code: "0xC000001D", Module: "d3d9.dll", ModuleOffset: 0x3FB124, VersionBody: "0.6.100"}
	a, err := NewHTTPModel(srv.URL, "test-model").Analyze(context.Background(),
		store.Object{Kind: "crash"}, crash, nil, []byte("body"))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if a.Score != 0.75 || len(a.Output) == 0 {
		t.Fatalf("analysis = %+v", a)
	}
	if got.Kind != "crash" || got.Version != "0.6.100" || got.Signature != "d3d9.dll+0x3FB124" || got.BodyHead != "body" {
		t.Fatalf("request = %+v", got)
	}
	if got.Facts == nil {
		t.Fatal("request carried no facts")
	}
}

func TestHTTPModelErrorOnNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := NewHTTPModel(srv.URL, "test-model").Analyze(context.Background(),
		store.Object{Kind: "log"}, nil, &store.SessionFacts{}, []byte("body"))
	if err == nil {
		t.Fatal("want an error for a 500")
	}
}

// A model outage leaves the object parsed: the analyzer's error is logged and
// skipped, it never fails the object.
func TestModelFailureLeavesObjectParsed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()

	st := newFakeStore()
	ing := newIngestor(st, newBucket(t))
	ing.Analyzers = append(ing.Analyzers, NewHTTPModel(srv.URL, "test-model"))
	if _, err := ing.Pass(context.Background(), []string{"crash/", "log/"}); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if o := st.objs[crashKey]; o.Status != "parsed" {
		t.Fatalf("status = %q, want parsed", o.Status)
	}
	if len(st.analyses) != 2 {
		t.Fatalf("analyses = %d, want only the rules outputs", len(st.analyses))
	}
}
