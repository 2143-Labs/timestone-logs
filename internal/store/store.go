// Package store holds the upload metadata: one row per accepted or rejected
// upload, in Postgres (CNPG in the tenant slice).
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxAttempts is the number of failed shipping attempts after which a row is
// marked failed instead of staying pending. The shipper retries 12 times; the
// server turns the twelfth failed ack into status='failed'.
const MaxAttempts = 12

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("store: not found")

// Rec is one uploads row. Filename, SizeBytes, Sha256 and KeyID are pointers
// because a rejection can be recorded before any of them is known.
type Rec struct {
	ID           string
	ReceivedAt   time.Time
	Filename     *string
	SizeBytes    *int64
	Sha256       *string
	KeyID        *string
	RemoteIP     *string
	Meta         []byte
	Status       string
	RejectReason *string
	ObjectKey    *string
	Attempts     int
	LastError    *string
	ShippedAt    *time.Time
}

// Store is the persistence interface. The server holds one; tests use a fake.
type Store interface {
	Insert(ctx context.Context, r Rec) error
	MarkShipped(ctx context.Context, id string, key string) error
	MarkFailed(ctx context.Context, id, errMsg string) error
	Pending(ctx context.Context, limit int) ([]Rec, error)
	Get(ctx context.Context, id string) (Rec, error)
	List(ctx context.Context, before time.Time, limit int) ([]Rec, error)
	Stats(ctx context.Context) (pending int, shipped24h int, err error)
}

// PGStore is the Postgres implementation.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPG connects to Postgres and verifies the connection.
func NewPG(ctx context.Context, dsn string) (*PGStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	return &PGStore{pool: pool}, nil
}

// Close releases the pool.
func (s *PGStore) Close() { s.pool.Close() }

const schema = `
CREATE TABLE IF NOT EXISTS uploads (
  id uuid PRIMARY KEY, received_at timestamptz NOT NULL DEFAULT now(),
  filename text, size_bytes bigint, sha256 text, key_id text, remote_ip inet, meta jsonb,
  status text NOT NULL DEFAULT 'spooled',
  reject_reason text,
  object_key text, attempts int NOT NULL DEFAULT 0, last_error text, shipped_at timestamptz);
CREATE INDEX IF NOT EXISTS uploads_received_at_idx ON uploads (received_at DESC);
`

// Migrate creates the schema. It is safe to run on every start.
func (s *PGStore) Migrate(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, schema); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

// cols is the select list, with id and inet rendered as text so both scan into
// plain Go strings.
const cols = `id::text, received_at, filename, size_bytes, sha256, key_id, remote_ip::text,
	meta, status, reject_reason, object_key, attempts, last_error, shipped_at`

type scanner interface {
	Scan(dest ...any) error
}

func scanRec(row scanner) (Rec, error) {
	var r Rec
	var meta []byte
	err := row.Scan(&r.ID, &r.ReceivedAt, &r.Filename, &r.SizeBytes, &r.Sha256, &r.KeyID,
		&r.RemoteIP, &meta, &r.Status, &r.RejectReason, &r.ObjectKey, &r.Attempts,
		&r.LastError, &r.ShippedAt)
	if err != nil {
		return Rec{}, err
	}
	r.Meta = meta
	return r, nil
}

const insertQ = `INSERT INTO uploads
	(id, received_at, filename, size_bytes, sha256, key_id, remote_ip, meta, status,
	 reject_reason, object_key, attempts, last_error, shipped_at)
	VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::inet, $8::jsonb, $9, $10, $11, $12, $13, $14)`

// Insert stores one row.
func (s *PGStore) Insert(ctx context.Context, r Rec) error {
	var meta []byte
	if len(r.Meta) > 0 {
		meta = r.Meta
	}
	_, err := s.pool.Exec(ctx, insertQ, r.ID, r.ReceivedAt, r.Filename, r.SizeBytes, r.Sha256,
		r.KeyID, r.RemoteIP, meta, r.Status, r.RejectReason, r.ObjectKey, r.Attempts,
		r.LastError, r.ShippedAt)
	if err != nil {
		return fmt.Errorf("store: insert: %w", err)
	}
	return nil
}

// MarkShipped records that the blob is in S3 under key.
func (s *PGStore) MarkShipped(ctx context.Context, id string, key string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE uploads
		SET status = 'shipped', object_key = $2, shipped_at = now(), last_error = NULL
		WHERE id = $1::uuid`, id, key)
	if err != nil {
		return fmt.Errorf("store: mark shipped: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkFailed records a failed shipping attempt. The row stays pending until the
// twelfth attempt, after which it is marked failed and no longer listed.
func (s *PGStore) MarkFailed(ctx context.Context, id, errMsg string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE uploads
		SET attempts = attempts + 1,
		    last_error = $2,
		    status = CASE WHEN attempts + 1 >= $3 THEN 'failed' ELSE status END
		WHERE id = $1::uuid`, id, errMsg, MaxAttempts)
	if err != nil {
		return fmt.Errorf("store: mark failed: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Pending returns spooled rows waiting to ship, oldest first.
func (s *PGStore) Pending(ctx context.Context, limit int) ([]Rec, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+cols+`
		FROM uploads WHERE status = 'spooled' ORDER BY received_at LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: pending: %w", err)
	}
	defer rows.Close()

	var out []Rec
	for rows.Next() {
		r, err := scanRec(rows)
		if err != nil {
			return nil, fmt.Errorf("store: pending scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: pending rows: %w", err)
	}
	return out, nil
}

// Get returns one row by id. A malformed id is simply not found, so a crafted
// URL cannot turn into a database error.
func (s *PGStore) Get(ctx context.Context, id string) (Rec, error) {
	if !isUUID(id) {
		return Rec{}, ErrNotFound
	}
	r, err := scanRec(s.pool.QueryRow(ctx, `SELECT `+cols+` FROM uploads WHERE id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Rec{}, ErrNotFound
	}
	if err != nil {
		return Rec{}, fmt.Errorf("store: get: %w", err)
	}
	return r, nil
}

// List returns rows received before t, newest first, every status included.
func (s *PGStore) List(ctx context.Context, before time.Time, limit int) ([]Rec, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+cols+`
		FROM uploads WHERE received_at < $1 ORDER BY received_at DESC LIMIT $2`, before, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	defer rows.Close()

	var out []Rec
	for rows.Next() {
		r, err := scanRec(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list rows: %w", err)
	}
	return out, nil
}

// isUUID reports whether id has the canonical 8-4-4-4-12 hex shape.
func isUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// Stats returns the spooled-row count and the number shipped in the last day.
// It doubles as the DB health check for /readyz.
func (s *PGStore) Stats(ctx context.Context) (pending int, shipped24h int, err error) {
	err = s.pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE status = 'spooled'),
		count(*) FILTER (WHERE status = 'shipped' AND shipped_at > now() - interval '24 hours')
		FROM uploads`).Scan(&pending, &shipped24h)
	if err != nil {
		return 0, 0, fmt.Errorf("store: stats: %w", err)
	}
	return pending, shipped24h, nil
}
