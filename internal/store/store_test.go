package store

import (
	"context"
	"maps"
	"os"
	"testing"
	"time"
)

// newTestStore connects to TEST_DATABASE_URL and starts from an empty schema.
// Tests in this package share the database, so none of them run in parallel.
func newTestStore(t *testing.T) *PGStore {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	s, err := NewPG(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPG: %v", err)
	}
	t.Cleanup(s.Close)
	if _, err := s.pool.Exec(ctx, `DROP TABLE IF EXISTS analyses, crash_facts, session_facts, replay_facts, objects, uploads`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	return s
}

func testObject(key, etag string) Object {
	return Object{
		Bucket: "timestone-logs", Key: key, ETag: etag, Kind: "crash",
		VersionKey: "0.6.100", InstallID: "0123456789abcdef0123456789abcdef",
		Day:          time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		SizeBytes:    100,
		LastModified: time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC),
		Gzip:         true,
	}
}

func tableExists(t *testing.T, s *PGStore, name string) bool {
	t.Helper()
	var reg *string
	if err := s.pool.QueryRow(context.Background(), `SELECT to_regclass($1)::text`, name).Scan(&reg); err != nil {
		t.Fatalf("to_regclass: %v", err)
	}
	return reg != nil
}

func TestMigrateDropsUploadsAndIsIdempotent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `CREATE TABLE uploads (id uuid PRIMARY KEY)`); err != nil {
		t.Fatalf("create uploads: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	if tableExists(t, s, "uploads") {
		t.Fatal("uploads still exists after Migrate")
	}
	for _, name := range []string{"objects", "crash_facts", "session_facts", "replay_facts", "analyses"} {
		if !tableExists(t, s, name) {
			t.Fatalf("%s missing after Migrate", name)
		}
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
}

// TestMigrateWidensAnExistingKindCheck starts from the CHECK that databases
// created before replays were indexed still carry.
func TestMigrateWidensAnExistingKindCheck(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `ALTER TABLE objects DROP CONSTRAINT objects_kind_check;
		ALTER TABLE objects ADD CONSTRAINT objects_kind_check CHECK (kind IN ('crash','log'))`); err != nil {
		t.Fatalf("restore the old check: %v", err)
	}
	o := testObject("desync/a", "e")
	o.Kind = "desync"
	if _, _, err := s.UpsertObject(ctx, o); err == nil {
		t.Fatal("the old check accepted a desync object")
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate over the old check: %v", err)
	}
	if _, _, err := s.UpsertObject(ctx, o); err != nil {
		t.Fatalf("desync object after Migrate: %v", err)
	}
	o.Key, o.Kind = "other/a", "other"
	if _, _, err := s.UpsertObject(ctx, o); err == nil {
		t.Fatal("the check accepted an unknown kind")
	}
}

func TestKnownETags(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	elsewhere := testObject("crash/a", "other")
	elsewhere.Bucket = "elsewhere"
	for _, o := range []Object{testObject("crash/a", "e1"), testObject("crash/b", "e2"), elsewhere} {
		if _, _, err := s.UpsertObject(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.KnownETags(ctx, "timestone-logs", []string{"crash/a", "crash/b", "crash/missing"})
	if err != nil {
		t.Fatalf("KnownETags: %v", err)
	}
	if want := map[string]string{"crash/a": "e1", "crash/b": "e2"}; !maps.Equal(got, want) {
		t.Fatalf("KnownETags = %v, want %v", got, want)
	}
	if got, err := s.KnownETags(ctx, "timestone-logs", nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("KnownETags(nil) = %v, %v, want an empty map", got, err)
	}
}

func TestReplayFactsRoundTripAndCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	o := testObject("desync/0.6.107/2026-12-21/0123456789abcdef-g42-7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000006.tsr.gz", "e")
	o.Kind = "desync"
	id, _, err := s.UpsertObject(ctx, o)
	if err != nil {
		t.Fatalf("upsert desync: %v", err)
	}
	cr := testObject("crash/0.6.103/2026-12-16/b6f5b35149e936fff43b6a2642496a63-580dabdf-ec5b-4a0d-895b-bf037fda5908.tsr.gz", "e")
	cr.Kind = "crashreplay"
	if _, _, err := s.UpsertObject(ctx, cr); err != nil {
		t.Fatalf("upsert crashreplay: %v", err)
	}

	started := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	want := ReplayFacts{
		ObjectID: id, Build: "0.6.107", Commit: "abc1234", StartedAt: &started,
		Frames: 1800, DesyncFrame: 1234, CrashFrame: 0, EndReason: 2, Winner: 255, LocalSide: 1,
		GameID: 7, MatchID: "0123456789abcdef", Chars: [2][3]int{{1, 21, 30}, {0, 2, 35}},
	}
	if err := s.SaveReplayFacts(ctx, want); err != nil {
		t.Fatalf("SaveReplayFacts: %v", err)
	}
	want.Frames = 1801
	if err := s.SaveReplayFacts(ctx, want); err != nil {
		t.Fatalf("second SaveReplayFacts: %v", err)
	}
	got, ok, err := s.GetReplayFacts(ctx, id)
	if err != nil || !ok {
		t.Fatalf("GetReplayFacts: ok=%v err=%v", ok, err)
	}
	if got.StartedAt == nil || !got.StartedAt.Equal(started) {
		t.Fatalf("started = %v, want %v", got.StartedAt, started)
	}
	got.StartedAt = want.StartedAt // compared above; pointers never match
	if got != want {
		t.Fatalf("facts = %+v, want %+v", got, want)
	}

	if _, err := s.pool.Exec(ctx, `DELETE FROM objects WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM replay_facts`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("replay_facts after delete = %d err=%v, want 0", n, err)
	}
	if _, ok, err := s.GetReplayFacts(ctx, id); ok || err != nil {
		t.Fatalf("GetReplayFacts after delete: ok=%v err=%v", ok, err)
	}
}

func TestUpsertCreatedThenUpdatedAndEtagResets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	o := testObject("crash/0.6.100/2026-12-13/a-1.log.gz", "e1")
	id, created, err := s.UpsertObject(ctx, o)
	if err != nil || !created {
		t.Fatalf("first upsert: created=%v err=%v", created, err)
	}
	id2, created, err := s.UpsertObject(ctx, o)
	if err != nil || created || id2 != id {
		t.Fatalf("second upsert: id=%s created=%v err=%v, want same id, created=false", id2, created, err)
	}

	if err := s.MarkParsed(ctx, id); err != nil {
		t.Fatal(err)
	}
	// Same etag: stays parsed.
	if _, _, err := s.UpsertObject(ctx, o); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetObject(ctx, id); got.Status != "parsed" {
		t.Fatalf("status after same-etag upsert = %q, want parsed", got.Status)
	}
	// New etag: the object was rewritten, so it is new again.
	o.ETag = "e2"
	if _, _, err := s.UpsertObject(ctx, o); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetObject(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "new" || got.Attempts != 0 || got.ETag != "e2" || !got.Gzip || got.Kind != "crash" {
		t.Fatalf("after etag change: %+v", got)
	}
	if !got.Day.Equal(o.Day) {
		t.Fatalf("day = %v, want %v", got.Day, o.Day)
	}
}

func TestDueSkipsExhaustedAndParsed(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	exhausted, _, _ := s.UpsertObject(ctx, testObject("crash/a", "e"))
	parsed, _, _ := s.UpsertObject(ctx, testObject("crash/b", "e"))
	fresh, _, _ := s.UpsertObject(ctx, testObject("crash/c", "e"))
	for range MaxAttempts {
		if err := s.MarkFailed(ctx, exhausted, "boom"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkParsed(ctx, parsed); err != nil {
		t.Fatal(err)
	}
	due, err := s.Due(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0].ID != fresh {
		t.Fatalf("due = %+v, want only %s", due, fresh)
	}
	got, _ := s.GetObject(ctx, exhausted)
	if got.Status != "failed" || got.Attempts != MaxAttempts || got.LastError == nil || *got.LastError != "boom" {
		t.Fatalf("exhausted = %+v", got)
	}
	st, err := s.Stats(ctx)
	if err != nil || st != (Stats{Objects: 3, Parsed: 1, Failed: 1}) {
		t.Fatalf("stats = %+v err=%v", st, err)
	}
}

func TestFactsRoundTripAndCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	id, _, err := s.UpsertObject(ctx, testObject("crash/a", "e"))
	if err != nil {
		t.Fatal(err)
	}
	cf := CrashFacts{ObjectID: id, Code: "0xC000001D", Module: "d3d9.dll", ModuleOffset: 0x3FB124,
		Backtrace: []string{"a", "b"}, Registers: map[string]string{"R8": "0000000000000001"}}
	if err := s.SaveCrashFacts(ctx, cf); err != nil {
		t.Fatal(err)
	}
	cf.Reason = "again"
	if err := s.SaveCrashFacts(ctx, cf); err != nil {
		t.Fatalf("second save (upsert): %v", err)
	}
	got, ok, err := s.GetCrashFacts(ctx, id)
	if err != nil || !ok || got.Module != "d3d9.dll" || got.ModuleOffset != 0x3FB124 ||
		len(got.Backtrace) != 2 || got.Registers["R8"] != "0000000000000001" || got.Reason != "again" {
		t.Fatalf("crash facts = %+v ok=%v err=%v", got, ok, err)
	}
	started := time.Date(2026, 12, 13, 2, 3, 4, 0, time.UTC)
	if err := s.SaveSessionFacts(ctx, SessionFacts{ObjectID: id, WindowsBuild: "10.0 build 26100", StartedAt: &started}); err != nil {
		t.Fatal(err)
	}
	sf, ok, err := s.GetSessionFacts(ctx, id)
	if err != nil || !ok || sf.WindowsBuild != "10.0 build 26100" || sf.StartedAt == nil || !sf.StartedAt.Equal(started) || sf.ErrorLines == nil {
		t.Fatalf("session facts = %+v ok=%v err=%v", sf, ok, err)
	}
	if err := s.SaveAnalysis(ctx, Analysis{ObjectID: id, Analyzer: "rules", AnalyzerVersion: "1", Output: []byte(`{"x":1}`), Score: 1}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.pool.Exec(ctx, `DELETE FROM objects WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"crash_facts", "session_facts", "analyses"} {
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM `+tbl).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s rows after delete = %d err=%v, want 0 (cascade)", tbl, n, err)
		}
	}
	if _, ok, _ := s.GetCrashFacts(ctx, id); ok {
		t.Fatal("crash facts still found after delete")
	}
	if _, err := s.GetObject(ctx, id); err != ErrNotFound {
		t.Fatalf("GetObject after delete = %v, want ErrNotFound", err)
	}
	if _, err := s.GetObject(ctx, "not-a-uuid"); err != ErrNotFound {
		t.Fatalf("GetObject(bad id) = %v, want ErrNotFound", err)
	}
}

func TestListObjectsFilters(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	a := testObject("crash/a", "e")
	b := testObject("log/b", "e")
	b.Kind, b.LastModified = "log", a.LastModified.Add(time.Hour)
	for _, o := range []Object{a, b} {
		if _, _, err := s.UpsertObject(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListObjects(ctx, Filter{})
	if err != nil || len(all) != 2 || all[0].Key != "log/b" {
		t.Fatalf("all = %+v err=%v, want newest first", all, err)
	}
	logs, _ := s.ListObjects(ctx, Filter{Kind: "log"})
	if len(logs) != 1 || logs[0].Key != "log/b" {
		t.Fatalf("kind=log = %+v", logs)
	}
	older, _ := s.ListObjects(ctx, Filter{Before: b.LastModified})
	if len(older) != 1 || older[0].Key != "crash/a" {
		t.Fatalf("before = %+v", older)
	}
	day, _ := s.ListObjects(ctx, Filter{Day: a.Day, Version: "0.6.100", InstallID: a.InstallID, Status: "new", Limit: 1})
	if len(day) != 1 {
		t.Fatalf("combined filter = %+v", day)
	}
	prefix, err := s.ListObjects(ctx, Filter{InstallID: "01234567"})
	if err != nil || len(prefix) != 2 {
		t.Fatalf("install prefix = %+v err=%v, want 2 rows", prefix, err)
	}
}
