package loader

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/store"
)

// Analyzer turns one object's facts and the head of its body into an
// analysis. head is the first bodyHeadBytes bytes of the plaintext. An error
// is logged and skipped by the ingestor; it never fails the object.
type Analyzer interface {
	Name() string
	Version() string
	Analyze(ctx context.Context, o store.Object, crash *store.CrashFacts, session *store.SessionFacts, head []byte) (store.Analysis, error)
}

// Rules is the deterministic analyzer that always runs.
type Rules struct{}

func (Rules) Name() string    { return "rules" }
func (Rules) Version() string { return "1" }

// Signature is the crash's grouping key: module+0xOFFSET, empty without a module.
func Signature(c *store.CrashFacts) string {
	if c == nil || c.Module == "" {
		return ""
	}
	return fmt.Sprintf("%s+0x%X", c.Module, c.ModuleOffset)
}

func (Rules) Analyze(_ context.Context, _ store.Object, crash *store.CrashFacts, session *store.SessionFacts, _ []byte) (store.Analysis, error) {
	var out any
	switch {
	case crash != nil:
		top := ""
		if len(crash.Backtrace) > 0 {
			top = crash.Backtrace[0]
		}
		out = map[string]string{"signature": Signature(crash), "code": crash.Code, "top_frame": top}
	case session != nil:
		out = map[string]int{"error_lines": len(session.ErrorLines)}
	default:
		return store.Analysis{}, fmt.Errorf("rules: no facts")
	}
	b, err := json.Marshal(out)
	if err != nil {
		return store.Analysis{}, err
	}
	return store.Analysis{Output: b, Score: 1}, nil
}

// HTTPModel posts the facts and the head of the body to a model endpoint. It
// runs only when LOGLOADER_MODEL_URL is set.
type HTTPModel struct {
	URL, Model string
	Client     *http.Client
}

// NewHTTPModel builds the model analyzer with a 30 s request timeout.
func NewHTTPModel(url, model string) *HTTPModel {
	return &HTTPModel{URL: url, Model: model, Client: &http.Client{Timeout: 30 * time.Second}}
}

func (m *HTTPModel) Name() string    { return "model" }
func (m *HTTPModel) Version() string { return m.Model }

// bodyHeadBytes is how much of the plaintext the analyzers see.
const bodyHeadBytes = 4096

type modelRequest struct {
	Kind      string `json:"kind"`
	Version   string `json:"version"`
	Signature string `json:"signature"`
	Code      string `json:"code"`
	Facts     any    `json:"facts"`
	BodyHead  string `json:"body_head"`
}

type modelResponse struct {
	Label string  `json:"label"`
	Score float64 `json:"score"`
	Notes string  `json:"notes"`
}

func (m *HTTPModel) Analyze(ctx context.Context, o store.Object, crash *store.CrashFacts, session *store.SessionFacts, head []byte) (store.Analysis, error) {
	req := modelRequest{Kind: o.Kind, Version: o.VersionKey}
	switch {
	case crash != nil:
		req.Signature, req.Code, req.Facts = Signature(crash), crash.Code, crash
		if crash.VersionBody != "" {
			req.Version = crash.VersionBody
		}
	case session != nil:
		req.Facts = session
		if session.VersionBody != "" {
			req.Version = session.VersionBody
		}
	}
	if len(head) > bodyHeadBytes {
		head = head[:bodyHeadBytes]
	}
	req.BodyHead = string(head)
	payload, err := json.Marshal(req)
	if err != nil {
		return store.Analysis{}, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, m.URL, bytes.NewReader(payload))
	if err != nil {
		return store.Analysis{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := m.Client.Do(hreq)
	if err != nil {
		return store.Analysis{}, fmt.Errorf("model: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return store.Analysis{}, fmt.Errorf("model: read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return store.Analysis{}, fmt.Errorf("model: status %d", resp.StatusCode)
	}
	var out modelResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return store.Analysis{}, fmt.Errorf("model: decode: %w", err)
	}
	return store.Analysis{Output: raw, Score: out.Score}, nil
}
