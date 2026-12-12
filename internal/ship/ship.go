// Package ship drains the spool to SeaweedFS. It runs as the sidecar container
// of the logs Deployment and speaks only to the loopback internal API.
package ship

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/s3"
)

// ErrUnauthorized means the internal bearer token was refused: the shipper
// cannot do anything useful until the secret is fixed, so it exits.
var ErrUnauthorized = errors.New("ship: internal token rejected")

// Config is the shipper's runtime contract.
type Config struct {
	InternalURL string
	Token       string
	S3          *s3.Client

	Poll        time.Duration
	RetryBase   time.Duration
	RetryMax    time.Duration
	MaxAttempts int
	// AttemptTimeout bounds one blob transfer (PUT + HEAD). A blackholed
	// endpoint must cost one deadline, not the kernel's connect timeout.
	AttemptTimeout time.Duration

	HTTP   *http.Client
	Logger *slog.Logger
	Now    func() time.Time
}

// Shipper walks the pending list and pushes blobs to S3.
type Shipper struct {
	cfg      Config
	failures map[string]*failure
}

type failure struct {
	attempts int
	next     time.Time
}

// New fills the defaults and validates the config.
func New(cfg Config) (*Shipper, error) {
	if cfg.InternalURL == "" {
		return nil, fmt.Errorf("ship: INTERNAL_URL is required")
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("ship: INTERNAL_TOKEN is required")
	}
	if cfg.S3 == nil {
		return nil, fmt.Errorf("ship: an S3 client is required")
	}
	if cfg.Poll <= 0 {
		cfg.Poll = 5 * time.Second
	}
	if cfg.RetryBase <= 0 {
		cfg.RetryBase = 5 * time.Second
	}
	if cfg.RetryMax <= 0 {
		cfg.RetryMax = 5 * time.Minute
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 12
	}
	if cfg.AttemptTimeout <= 0 {
		// Well under the kernel's connect timeout, and generous for a 33 MiB
		// blob over the tunnel.
		cfg.AttemptTimeout = 45 * time.Second
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Shipper{cfg: cfg, failures: make(map[string]*failure)}, nil
}

// Env is what the ship subcommand reads from the environment.
type Env struct {
	InternalURL string
	Token       string
	Poll        time.Duration
	Endpoint    string
	Bucket      string
	Region      string
	AccessKey   string
	SecretKey   string
}

// LoadEnv reads the ship environment, naming every missing variable.
func LoadEnv() (Env, error) {
	var missing []string
	get := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}
	var e Env
	e.InternalURL = get("INTERNAL_URL")
	e.Token = get("INTERNAL_TOKEN")
	e.Endpoint = get("S3_ENDPOINT")
	e.Bucket = get("S3_BUCKET")
	e.Region = get("S3_REGION")
	e.AccessKey = get("S3_ACCESS_KEY")
	e.SecretKey = get("S3_SECRET_KEY")
	poll := get("POLL")
	if len(missing) > 0 {
		return Env{}, fmt.Errorf("ship: missing required environment variable(s): %s", strings.Join(missing, ", "))
	}
	d, err := time.ParseDuration(poll)
	if err != nil || d <= 0 {
		return Env{}, fmt.Errorf("ship: POLL must be a positive duration, got %q", poll)
	}
	e.Poll = d
	return e, nil
}

// Run polls until the context is cancelled, returning ErrUnauthorized if the
// token is refused and nil on a clean shutdown.
func (s *Shipper) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.cfg.Poll)
	defer ticker.Stop()
	for {
		err := s.Step(ctx)
		if errors.Is(err, ErrUnauthorized) {
			return err
		}
		if err != nil && ctx.Err() == nil {
			s.cfg.Logger.Warn("ship: poll failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Step is one poll: fetch the pending rows and ship those whose backoff has
// elapsed. Errors are per-row and reported through acks; only a rejected token
// is fatal.
func (s *Shipper) Step(ctx context.Context) error {
	items, err := s.pending(ctx)
	if err != nil {
		return err
	}
	now := s.cfg.Now()
	for _, it := range items {
		f := s.failures[it.ID]
		if f != nil {
			if f.attempts >= s.cfg.MaxAttempts || now.Before(f.next) {
				continue
			}
		}
		if err := s.ship(ctx, it); err != nil {
			if errors.Is(err, ErrUnauthorized) {
				return err
			}
			attempts := 1
			if f != nil {
				attempts = f.attempts + 1
			}
			delay := s.backoff(attempts)
			s.failures[it.ID] = &failure{attempts: attempts, next: s.cfg.Now().Add(delay)}
			s.cfg.Logger.Warn("ship: row failed", "id", it.ID, "attempt", attempts,
				"retry_in", delay, "error", err)
			if ackErr := s.ack(ctx, it.ID, false, err.Error()); ackErr != nil {
				if errors.Is(ackErr, ErrUnauthorized) {
					return ackErr
				}
				s.cfg.Logger.Warn("ship: failure ack rejected", "id", it.ID, "error", ackErr)
			}
			continue
		}
		delete(s.failures, it.ID)
		if err := s.ack(ctx, it.ID, true, ""); err != nil {
			return err
		}
		s.cfg.Logger.Info("ship: shipped", "id", it.ID)
	}
	return nil
}

// backoff is RetryBase doubled per failed attempt, capped at RetryMax.
func (s *Shipper) backoff(attempts int) time.Duration {
	d := s.cfg.RetryBase
	for i := 1; i < attempts; i++ {
		if d >= s.cfg.RetryMax {
			break
		}
		d *= 2
	}
	if d > s.cfg.RetryMax {
		d = s.cfg.RetryMax
	}
	return d
}

func (s *Shipper) ship(ctx context.Context, it pendingItem) error {
	if it.ID == "" {
		return fmt.Errorf("ship: pending row has no id")
	}
	if it.Name == "" {
		return fmt.Errorf("ship: row %s has no file name", it.ID)
	}
	resp, err := s.get(ctx, "/internal/v1/blob/"+url.PathEscape(it.ID))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("ship: the spool no longer holds row %s", it.ID)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("ship: blob fetch returned %s", resp.Status)
	}

	// SigV4 hashes the payload, so the body must be seekable: hold one blob
	// (bounded by MAX_UPLOAD_BYTES; 33 MiB here) and retry from the start.
	blob, err := io.ReadAll(io.LimitReader(resp.Body, 33<<20))
	if err != nil {
		return fmt.Errorf("ship: read blob: %w", err)
	}
	size := int64(len(blob))
	if it.Size > 0 && it.Size != size {
		return fmt.Errorf("ship: blob is %d bytes, the row says %d", size, it.Size)
	}

	key := s3.ObjectKey(it.ReceivedAt, it.Name)
	// Bound the transfer. Without a deadline a blackholed endpoint (a dropped
	// tunnel, a firewall that swallows SYNs) blocks the whole loop for the
	// kernel's connect timeout — two minutes per attempt, during which no other
	// row ships and `attempts` never moves. One attempt, one deadline.
	putCtx, cancelPut := context.WithTimeout(ctx, s.cfg.AttemptTimeout)
	defer cancelPut()
	if err := s.cfg.S3.Put(putCtx, key, bytes.NewReader(blob), size); err != nil {
		return err
	}
	stored, err := s.cfg.S3.Head(putCtx, key)
	if err != nil {
		return err
	}
	if stored != size {
		return fmt.Errorf("ship: object %s is %d bytes, expected %d", key, stored, size)
	}
	return nil
}

func (s *Shipper) pending(ctx context.Context) ([]pendingItem, error) {
	resp, err := s.get(ctx, "/internal/v1/pending")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("ship: pending returned %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var items []pendingItem
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&items); err != nil {
		return nil, fmt.Errorf("ship: decode pending: %w", err)
	}
	return items, nil
}

func (s *Shipper) ack(ctx context.Context, id string, ok bool, msg string) error {
	payload, err := json.Marshal(map[string]any{"id": id, "ok": ok, "error": msg})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.InternalURL+"/internal/v1/ack",
		bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("ship: ack %s: %w", id, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrUnauthorized
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ship: ack %s returned %s", id, resp.Status)
	}
	return nil
}

func (s *Shipper) get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.InternalURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ship: internal request: %w", err)
	}
	return resp, nil
}

// pendingItem mirrors the server's /internal/v1/pending shape.
type pendingItem struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	ReceivedAt time.Time `json:"received_at"`
	Size       int64     `json:"size"`
	Sha256     string    `json:"sha256"`
	Attempts   int       `json:"attempts"`
}
