// Package store indexes the crash logs, session logs and replays that
// upstream's Worker writes to R2 under crash/, log/ and desync/: one row per
// object, the facts parsed from its body and the analyses run over it, in
// Postgres (CNPG in the tenant slice).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MaxAttempts is the number of failed processing attempts after which an
// object is no longer due. Requeue by hand: see LOGS.md.
const MaxAttempts = 5

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("store: not found")

// Object is one R2 object under crash/, log/ or desync/.
type Object struct {
	ID, Bucket, Key, ETag       string
	Kind, VersionKey, InstallID string // from the key; Kind is "crash", "log", "desync" or "crashreplay"
	Day                         time.Time
	SizeBytes                   int64
	LastModified, FirstSeen     time.Time
	Gzip                        bool   // the Worker names a gzipped body .log.gz
	Status                      string // "new" | "parsed" | "failed"
	Attempts                    int
	LastError                   *string
}

// CrashFacts is what the loader extracts from a crash body.
type CrashFacts struct {
	ObjectID, VersionBody, Commit, Reason, Code, Module string
	ModuleOffset                                        int64
	Backtrace                                           []string
	Registers                                           map[string]string
	LoadedCharacters                                    string
}

// SessionFacts is what the loader extracts from a session log.
type SessionFacts struct {
	ObjectID, VersionBody, WindowsBuild, CPU, PowerSource string
	LogicalCores, MemoryMB, LineCount                     int
	StartedAt                                             *time.Time
	ErrorLines                                            []string
}

// ReplayFacts is what the loader reads from a replay's 384-byte TSRP header
// (upstream UMVC3Hook/code/replay.h; packed, little-endian). Winner is 255
// when the game had no winner; MatchID is 16 lowercase hex characters, empty
// when the header's matchId is 0.
type ReplayFacts struct {
	ObjectID, Build, Commit, MatchID string
	StartedAt                        *time.Time // header startTime (FILETIME, 100 ns since 1601), UTC; nil when 0
	Frames, DesyncFrame, CrashFrame  int
	EndReason, Winner, LocalSide     int
	GameID                           int64     // header gameId (uint32); the column is bigint
	Chars                            [2][3]int // character ids, team then slot
}

// Analysis is one analyzer's output for one object.
type Analysis struct {
	ObjectID, Analyzer, AnalyzerVersion string
	Output                              []byte // JSON
	Score                               float64
}

// Filter narrows ListObjects. Zero fields match everything; InstallID matches
// by prefix, the rest exactly.
type Filter struct {
	Kind, InstallID, Version, Status string
	Day                              time.Time // zero = any
	Before                           time.Time // zero = now; pages by last_modified
	Limit                            int       // 0 = 200
}

// Stats doubles as the database health check for /readyz.
type Stats struct{ Objects, Parsed, Failed int }

// Store is the persistence interface. Both binaries hold one; tests use a fake.
type Store interface {
	Migrate(ctx context.Context) error
	UpsertObject(ctx context.Context, o Object) (id string, created bool, err error)
	// KnownETags returns the stored etag of each of keys that is already indexed.
	KnownETags(ctx context.Context, bucket string, keys []string) (map[string]string, error)
	Due(ctx context.Context, limit int) ([]Object, error)
	MarkParsed(ctx context.Context, id string) error
	MarkFailed(ctx context.Context, id, msg string) error
	SaveCrashFacts(ctx context.Context, f CrashFacts) error
	SaveSessionFacts(ctx context.Context, f SessionFacts) error
	SaveReplayFacts(ctx context.Context, f ReplayFacts) error
	SaveAnalysis(ctx context.Context, a Analysis) error
	ListObjects(ctx context.Context, f Filter) ([]Object, error)
	GetObject(ctx context.Context, id string) (Object, error) // ErrNotFound when absent
	GetCrashFacts(ctx context.Context, id string) (CrashFacts, bool, error)
	GetSessionFacts(ctx context.Context, id string) (SessionFacts, bool, error)
	GetReplayFacts(ctx context.Context, id string) (ReplayFacts, bool, error)
	Stats(ctx context.Context) (Stats, error)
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

// migrateLock serialises Migrate across logreview and logloader starting at
// the same moment.
const migrateLock = 7311

// schema drops the uploads table of the retired HMAC upload path, then creates
// the index. Every statement is idempotent, so it runs on every start.
const schema = `
DROP TABLE IF EXISTS uploads;

CREATE TABLE IF NOT EXISTS objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket text NOT NULL, key text NOT NULL, etag text NOT NULL DEFAULT '',
  kind text NOT NULL CHECK (kind IN ('crash','log','desync','crashreplay')),
  version_key text NOT NULL DEFAULT '', install_id text NOT NULL DEFAULT '',
  day date NOT NULL, size_bytes bigint NOT NULL DEFAULT 0,
  last_modified timestamptz NOT NULL, first_seen timestamptz NOT NULL DEFAULT now(),
  gzip boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'new' CHECK (status IN ('new','parsed','failed')),
  attempts int NOT NULL DEFAULT 0, last_error text,
  UNIQUE (bucket, key));
ALTER TABLE objects DROP CONSTRAINT IF EXISTS objects_kind_check;
ALTER TABLE objects ADD CONSTRAINT objects_kind_check CHECK (kind IN ('crash','log','desync','crashreplay'));
CREATE INDEX IF NOT EXISTS objects_lm_idx ON objects (last_modified DESC);
CREATE INDEX IF NOT EXISTS objects_due_idx ON objects (status, last_modified) WHERE status <> 'parsed';

CREATE TABLE IF NOT EXISTS crash_facts (
  object_id uuid PRIMARY KEY REFERENCES objects(id) ON DELETE CASCADE,
  version_body text NOT NULL DEFAULT '', commit text NOT NULL DEFAULT '',
  reason text NOT NULL DEFAULT '', code text NOT NULL DEFAULT '',
  module text NOT NULL DEFAULT '', module_offset bigint NOT NULL DEFAULT 0,
  backtrace jsonb NOT NULL DEFAULT '[]', registers jsonb NOT NULL DEFAULT '{}',
  loaded_characters text NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS crash_sig_idx ON crash_facts (module, module_offset);

CREATE TABLE IF NOT EXISTS session_facts (
  object_id uuid PRIMARY KEY REFERENCES objects(id) ON DELETE CASCADE,
  version_body text NOT NULL DEFAULT '', windows_build text NOT NULL DEFAULT '',
  cpu text NOT NULL DEFAULT '', logical_cores int NOT NULL DEFAULT 0,
  memory_mb int NOT NULL DEFAULT 0, power_source text NOT NULL DEFAULT '',
  started_at timestamptz, line_count int NOT NULL DEFAULT 0,
  error_lines jsonb NOT NULL DEFAULT '[]');

CREATE TABLE IF NOT EXISTS replay_facts (
  object_id uuid PRIMARY KEY REFERENCES objects(id) ON DELETE CASCADE,
  build text NOT NULL DEFAULT '', commit text NOT NULL DEFAULT '',
  started_at timestamptz,
  frames int NOT NULL DEFAULT 0, desync_frame int NOT NULL DEFAULT 0, crash_frame int NOT NULL DEFAULT 0,
  end_reason int NOT NULL DEFAULT 0, winner int NOT NULL DEFAULT 255, local_side int NOT NULL DEFAULT 0,
  game_id bigint NOT NULL DEFAULT 0, match_id text NOT NULL DEFAULT '',
  chars jsonb NOT NULL DEFAULT '[[0,0,0],[0,0,0]]');

CREATE TABLE IF NOT EXISTS analyses (
  object_id uuid NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
  analyzer text NOT NULL, analyzer_version text NOT NULL,
  output jsonb NOT NULL DEFAULT '{}', score double precision NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (object_id, analyzer, analyzer_version));
`

// Migrate creates the schema under an advisory lock, in one transaction.
func (s *PGStore) Migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrateLock); err != nil {
		return fmt.Errorf("store: migrate lock: %w", err)
	}
	if _, err := tx.Exec(ctx, schema); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: migrate commit: %w", err)
	}
	return nil
}

// objCols is the select list, with id rendered as text so it scans into a
// plain Go string.
const objCols = `id::text, bucket, key, etag, kind, version_key, install_id, day, size_bytes,
	last_modified, first_seen, gzip, status, attempts, last_error`

type scanner interface {
	Scan(dest ...any) error
}

func scanObject(row scanner) (Object, error) {
	var o Object
	err := row.Scan(&o.ID, &o.Bucket, &o.Key, &o.ETag, &o.Kind, &o.VersionKey, &o.InstallID,
		&o.Day, &o.SizeBytes, &o.LastModified, &o.FirstSeen, &o.Gzip, &o.Status, &o.Attempts,
		&o.LastError)
	return o, err
}

func collectObjects(rows pgx.Rows, what string) ([]Object, error) {
	defer rows.Close()
	var out []Object
	for rows.Next() {
		o, err := scanObject(rows)
		if err != nil {
			return nil, fmt.Errorf("store: %s scan: %w", what, err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: %s rows: %w", what, err)
	}
	return out, nil
}

// UpsertObject records a listed object. A changed etag means the object was
// rewritten, so it goes back to new with a fresh attempt budget.
func (s *PGStore) UpsertObject(ctx context.Context, o Object) (string, bool, error) {
	var id string
	var created bool
	err := s.pool.QueryRow(ctx, `INSERT INTO objects
		(bucket, key, etag, kind, version_key, install_id, day, size_bytes, last_modified, gzip)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (bucket, key) DO UPDATE SET
		  etag = EXCLUDED.etag, size_bytes = EXCLUDED.size_bytes,
		  last_modified = EXCLUDED.last_modified,
		  status = CASE WHEN objects.etag <> EXCLUDED.etag THEN 'new' ELSE objects.status END,
		  attempts = CASE WHEN objects.etag <> EXCLUDED.etag THEN 0 ELSE objects.attempts END
		RETURNING id::text, (xmax = 0)`,
		o.Bucket, o.Key, o.ETag, o.Kind, o.VersionKey, o.InstallID, o.Day, o.SizeBytes,
		o.LastModified, o.Gzip).Scan(&id, &created)
	if err != nil {
		return "", false, fmt.Errorf("store: upsert %s: %w", o.Key, err)
	}
	return id, created, nil
}

// KnownETags returns the stored etag of each of keys that is already indexed.
func (s *PGStore) KnownETags(ctx context.Context, bucket string, keys []string) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT key, etag FROM objects WHERE bucket = $1 AND key = ANY($2)`, bucket, keys)
	if err != nil {
		return nil, fmt.Errorf("store: known etags: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string, len(keys))
	for rows.Next() {
		var key, etag string
		if err := rows.Scan(&key, &etag); err != nil {
			return nil, fmt.Errorf("store: known etags: %w", err)
		}
		out[key] = etag
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: known etags: %w", err)
	}
	return out, nil
}

// Due returns objects still to process, oldest first, skipping any that have
// used their attempt budget.
func (s *PGStore) Due(ctx context.Context, limit int) ([]Object, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+objCols+` FROM objects
		WHERE status <> 'parsed' AND attempts < $2 ORDER BY last_modified LIMIT $1`, limit, MaxAttempts)
	if err != nil {
		return nil, fmt.Errorf("store: due: %w", err)
	}
	return collectObjects(rows, "due")
}

func (s *PGStore) execOne(ctx context.Context, what, q string, args ...any) error {
	tag, err := s.pool.Exec(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkParsed records a successful pass over the object.
func (s *PGStore) MarkParsed(ctx context.Context, id string) error {
	return s.execOne(ctx, "mark parsed",
		`UPDATE objects SET status = 'parsed', last_error = NULL WHERE id = $1::uuid`, id)
}

// MarkFailed records a failed attempt and its reason.
func (s *PGStore) MarkFailed(ctx context.Context, id, msg string) error {
	return s.execOne(ctx, "mark failed",
		`UPDATE objects SET status = 'failed', attempts = attempts + 1, last_error = $2
		 WHERE id = $1::uuid`, id, msg)
}

// SaveCrashFacts replaces the crash facts of one object.
func (s *PGStore) SaveCrashFacts(ctx context.Context, f CrashFacts) error {
	bt, err := json.Marshal(nonNilStrings(f.Backtrace))
	if err != nil {
		return fmt.Errorf("store: crash facts: %w", err)
	}
	regs := f.Registers
	if regs == nil {
		regs = map[string]string{}
	}
	rj, err := json.Marshal(regs)
	if err != nil {
		return fmt.Errorf("store: crash facts: %w", err)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO crash_facts
		(object_id, version_body, commit, reason, code, module, module_offset, backtrace, registers, loaded_characters)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10)
		ON CONFLICT (object_id) DO UPDATE SET
		  version_body = EXCLUDED.version_body, commit = EXCLUDED.commit, reason = EXCLUDED.reason,
		  code = EXCLUDED.code, module = EXCLUDED.module, module_offset = EXCLUDED.module_offset,
		  backtrace = EXCLUDED.backtrace, registers = EXCLUDED.registers,
		  loaded_characters = EXCLUDED.loaded_characters`,
		f.ObjectID, f.VersionBody, f.Commit, f.Reason, f.Code, f.Module, f.ModuleOffset,
		string(bt), string(rj), f.LoadedCharacters)
	if err != nil {
		return fmt.Errorf("store: crash facts: %w", err)
	}
	return nil
}

// SaveSessionFacts replaces the session facts of one object.
func (s *PGStore) SaveSessionFacts(ctx context.Context, f SessionFacts) error {
	el, err := json.Marshal(nonNilStrings(f.ErrorLines))
	if err != nil {
		return fmt.Errorf("store: session facts: %w", err)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO session_facts
		(object_id, version_body, windows_build, cpu, logical_cores, memory_mb, power_source, started_at, line_count, error_lines)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
		ON CONFLICT (object_id) DO UPDATE SET
		  version_body = EXCLUDED.version_body, windows_build = EXCLUDED.windows_build,
		  cpu = EXCLUDED.cpu, logical_cores = EXCLUDED.logical_cores, memory_mb = EXCLUDED.memory_mb,
		  power_source = EXCLUDED.power_source, started_at = EXCLUDED.started_at,
		  line_count = EXCLUDED.line_count, error_lines = EXCLUDED.error_lines`,
		f.ObjectID, f.VersionBody, f.WindowsBuild, f.CPU, f.LogicalCores, f.MemoryMB,
		f.PowerSource, f.StartedAt, f.LineCount, string(el))
	if err != nil {
		return fmt.Errorf("store: session facts: %w", err)
	}
	return nil
}

// SaveReplayFacts replaces the replay facts of one object.
func (s *PGStore) SaveReplayFacts(ctx context.Context, f ReplayFacts) error {
	ch, err := json.Marshal(f.Chars)
	if err != nil {
		return fmt.Errorf("store: replay facts: %w", err)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO replay_facts
		(object_id, build, commit, started_at, frames, desync_frame, crash_frame, end_reason, winner, local_side, game_id, match_id, chars)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
		ON CONFLICT (object_id) DO UPDATE SET
		  build = EXCLUDED.build, commit = EXCLUDED.commit, started_at = EXCLUDED.started_at,
		  frames = EXCLUDED.frames, desync_frame = EXCLUDED.desync_frame, crash_frame = EXCLUDED.crash_frame,
		  end_reason = EXCLUDED.end_reason, winner = EXCLUDED.winner, local_side = EXCLUDED.local_side,
		  game_id = EXCLUDED.game_id, match_id = EXCLUDED.match_id, chars = EXCLUDED.chars`,
		f.ObjectID, f.Build, f.Commit, f.StartedAt, f.Frames, f.DesyncFrame, f.CrashFrame,
		f.EndReason, f.Winner, f.LocalSide, f.GameID, f.MatchID, string(ch))
	if err != nil {
		return fmt.Errorf("store: replay facts: %w", err)
	}
	return nil
}

// SaveAnalysis replaces one analyzer version's output for one object.
func (s *PGStore) SaveAnalysis(ctx context.Context, a Analysis) error {
	out := a.Output
	if len(out) == 0 {
		out = []byte("{}")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO analyses (object_id, analyzer, analyzer_version, output, score)
		VALUES ($1::uuid, $2, $3, $4::jsonb, $5)
		ON CONFLICT (object_id, analyzer, analyzer_version) DO UPDATE SET
		  output = EXCLUDED.output, score = EXCLUDED.score, created_at = now()`,
		a.ObjectID, a.Analyzer, a.AnalyzerVersion, string(out), a.Score)
	if err != nil {
		return fmt.Errorf("store: analysis: %w", err)
	}
	return nil
}

// ListObjects returns objects newest first, narrowed by f.
func (s *PGStore) ListObjects(ctx context.Context, f Filter) ([]Object, error) {
	before := f.Before
	if before.IsZero() {
		before = time.Now()
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	where := []string{"last_modified < $1"}
	args := []any{before}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.Kind != "" {
		add("kind = $%d", f.Kind)
	}
	if f.InstallID != "" {
		add("starts_with(install_id, $%d)", f.InstallID)
	}
	if f.Version != "" {
		add("version_key = $%d", f.Version)
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if !f.Day.IsZero() {
		add("day = $%d", f.Day)
	}
	args = append(args, limit)
	q := `SELECT ` + objCols + ` FROM objects WHERE ` + strings.Join(where, " AND ") +
		fmt.Sprintf(` ORDER BY last_modified DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	return collectObjects(rows, "list")
}

// GetObject returns one object. A malformed id is simply not found, so a
// crafted URL cannot turn into a database error.
func (s *PGStore) GetObject(ctx context.Context, id string) (Object, error) {
	if !IsUUID(id) {
		return Object{}, ErrNotFound
	}
	o, err := scanObject(s.pool.QueryRow(ctx, `SELECT `+objCols+` FROM objects WHERE id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Object{}, ErrNotFound
	}
	if err != nil {
		return Object{}, fmt.Errorf("store: get: %w", err)
	}
	return o, nil
}

// GetCrashFacts returns the crash facts of one object, if any.
func (s *PGStore) GetCrashFacts(ctx context.Context, id string) (CrashFacts, bool, error) {
	if !IsUUID(id) {
		return CrashFacts{}, false, nil
	}
	f := CrashFacts{ObjectID: id}
	var bt, regs []byte
	err := s.pool.QueryRow(ctx, `SELECT version_body, commit, reason, code, module, module_offset,
		backtrace, registers, loaded_characters FROM crash_facts WHERE object_id = $1::uuid`, id).
		Scan(&f.VersionBody, &f.Commit, &f.Reason, &f.Code, &f.Module, &f.ModuleOffset, &bt, &regs,
			&f.LoadedCharacters)
	if errors.Is(err, pgx.ErrNoRows) {
		return CrashFacts{}, false, nil
	}
	if err != nil {
		return CrashFacts{}, false, fmt.Errorf("store: crash facts: %w", err)
	}
	if err := json.Unmarshal(bt, &f.Backtrace); err != nil {
		return CrashFacts{}, false, fmt.Errorf("store: crash facts backtrace: %w", err)
	}
	if err := json.Unmarshal(regs, &f.Registers); err != nil {
		return CrashFacts{}, false, fmt.Errorf("store: crash facts registers: %w", err)
	}
	return f, true, nil
}

// GetSessionFacts returns the session facts of one object, if any.
func (s *PGStore) GetSessionFacts(ctx context.Context, id string) (SessionFacts, bool, error) {
	if !IsUUID(id) {
		return SessionFacts{}, false, nil
	}
	f := SessionFacts{ObjectID: id}
	var el []byte
	err := s.pool.QueryRow(ctx, `SELECT version_body, windows_build, cpu, logical_cores, memory_mb,
		power_source, started_at, line_count, error_lines FROM session_facts WHERE object_id = $1::uuid`, id).
		Scan(&f.VersionBody, &f.WindowsBuild, &f.CPU, &f.LogicalCores, &f.MemoryMB, &f.PowerSource,
			&f.StartedAt, &f.LineCount, &el)
	if errors.Is(err, pgx.ErrNoRows) {
		return SessionFacts{}, false, nil
	}
	if err != nil {
		return SessionFacts{}, false, fmt.Errorf("store: session facts: %w", err)
	}
	if err := json.Unmarshal(el, &f.ErrorLines); err != nil {
		return SessionFacts{}, false, fmt.Errorf("store: session facts error lines: %w", err)
	}
	return f, true, nil
}

// GetReplayFacts returns the replay facts of one object, if any.
func (s *PGStore) GetReplayFacts(ctx context.Context, id string) (ReplayFacts, bool, error) {
	if !IsUUID(id) {
		return ReplayFacts{}, false, nil
	}
	f := ReplayFacts{ObjectID: id}
	var ch []byte
	err := s.pool.QueryRow(ctx, `SELECT build, commit, started_at, frames, desync_frame, crash_frame,
		end_reason, winner, local_side, game_id, match_id, chars FROM replay_facts WHERE object_id = $1::uuid`, id).
		Scan(&f.Build, &f.Commit, &f.StartedAt, &f.Frames, &f.DesyncFrame, &f.CrashFrame,
			&f.EndReason, &f.Winner, &f.LocalSide, &f.GameID, &f.MatchID, &ch)
	if errors.Is(err, pgx.ErrNoRows) {
		return ReplayFacts{}, false, nil
	}
	if err != nil {
		return ReplayFacts{}, false, fmt.Errorf("store: replay facts: %w", err)
	}
	if err := json.Unmarshal(ch, &f.Chars); err != nil {
		return ReplayFacts{}, false, fmt.Errorf("store: replay facts chars: %w", err)
	}
	return f, true, nil
}

// Stats counts objects by outcome. It doubles as the DB health check.
func (s *PGStore) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.pool.QueryRow(ctx, `SELECT count(*),
		count(*) FILTER (WHERE status = 'parsed'),
		count(*) FILTER (WHERE status = 'failed')
		FROM objects`).Scan(&st.Objects, &st.Parsed, &st.Failed)
	if err != nil {
		return Stats{}, fmt.Errorf("store: stats: %w", err)
	}
	return st, nil
}

// IsUUID reports whether id has the canonical 8-4-4-4-12 hex shape.
func IsUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := range len(id) {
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

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ListAnalyses returns every analyzer's output for one object.
func (s *PGStore) ListAnalyses(ctx context.Context, objectID string) ([]Analysis, error) {
	if !IsUUID(objectID) {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT analyzer, analyzer_version, output, score
		FROM analyses WHERE object_id = $1::uuid ORDER BY analyzer, analyzer_version`, objectID)
	if err != nil {
		return nil, fmt.Errorf("store: analyses: %w", err)
	}
	defer rows.Close()
	var out []Analysis
	for rows.Next() {
		a := Analysis{ObjectID: objectID}
		var out2 []byte
		if err := rows.Scan(&a.Analyzer, &a.AnalyzerVersion, &out2, &a.Score); err != nil {
			return nil, fmt.Errorf("store: analyses scan: %w", err)
		}
		a.Output = out2
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: analyses rows: %w", err)
	}
	return out, nil
}
