package loader

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/2143-Labs/timestone-logs/internal/s3"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// fakeStore is an in-memory store.Store.
type fakeStore struct {
	objs     map[string]store.Object
	order    []string
	crash    map[string]store.CrashFacts
	session  map[string]store.SessionFacts
	replay   map[string]store.ReplayFacts
	analyses []store.Analysis
	failures map[string]string
	upserts  int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		objs: map[string]store.Object{}, crash: map[string]store.CrashFacts{},
		session: map[string]store.SessionFacts{}, replay: map[string]store.ReplayFacts{},
		failures: map[string]string{},
	}
}

func (f *fakeStore) Migrate(context.Context) error { return nil }

func (f *fakeStore) UpsertObject(_ context.Context, o store.Object) (string, bool, error) {
	f.upserts++
	for id, old := range f.objs {
		if old.Key == o.Key {
			if old.ETag != o.ETag {
				old.Status, old.Attempts = "new", 0
			}
			old.ETag = o.ETag
			f.objs[id] = old
			return id, false, nil
		}
	}
	o.ID = o.Key
	o.Status = "new"
	f.objs[o.ID] = o
	f.order = append(f.order, o.ID)
	return o.ID, true, nil
}

func (f *fakeStore) KnownETags(_ context.Context, _ string, keys []string) (map[string]string, error) {
	out := map[string]string{}
	for _, o := range f.objs {
		if slices.Contains(keys, o.Key) {
			out[o.Key] = o.ETag
		}
	}
	return out, nil
}

func (f *fakeStore) Due(_ context.Context, limit int) ([]store.Object, error) {
	var out []store.Object
	for _, id := range f.order {
		if o := f.objs[id]; o.Status != "parsed" && o.Attempts < store.MaxAttempts {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastModified.Before(out[j].LastModified) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) MarkParsed(_ context.Context, id string) error {
	o := f.objs[id]
	o.Status, o.LastError = "parsed", nil
	f.objs[id] = o
	return nil
}

func (f *fakeStore) MarkFailed(_ context.Context, id, msg string) error {
	o := f.objs[id]
	o.Status, o.LastError, o.Attempts = "failed", &msg, o.Attempts+1
	f.objs[id] = o
	f.failures[id] = msg
	return nil
}

func (f *fakeStore) SaveCrashFacts(_ context.Context, c store.CrashFacts) error {
	f.crash[c.ObjectID] = c
	return nil
}

func (f *fakeStore) SaveSessionFacts(_ context.Context, s store.SessionFacts) error {
	f.session[s.ObjectID] = s
	return nil
}

func (f *fakeStore) SaveReplayFacts(_ context.Context, r store.ReplayFacts) error {
	f.replay[r.ObjectID] = r
	return nil
}

func (f *fakeStore) SaveAnalysis(_ context.Context, a store.Analysis) error {
	f.analyses = append(f.analyses, a)
	return nil
}

func (f *fakeStore) ListObjects(context.Context, store.Filter) ([]store.Object, error) {
	return nil, nil
}
func (f *fakeStore) GetObject(_ context.Context, id string) (store.Object, error) {
	return f.objs[id], nil
}
func (f *fakeStore) GetCrashFacts(context.Context, string) (store.CrashFacts, bool, error) {
	return store.CrashFacts{}, false, nil
}
func (f *fakeStore) GetSessionFacts(context.Context, string) (store.SessionFacts, bool, error) {
	return store.SessionFacts{}, false, nil
}
func (f *fakeStore) GetReplayFacts(context.Context, string) (store.ReplayFacts, bool, error) {
	return store.ReplayFacts{}, false, nil
}
func (f *fakeStore) Stats(context.Context) (store.Stats, error) { return store.Stats{}, nil }

// fakeBucket serves a fixed listing and bodies by key. page is the listing's
// page size; 0 means one page.
type fakeBucket struct {
	objs  []s3.Object
	bodys map[string][]byte
	page  int
}

func (b *fakeBucket) List(_ context.Context, prefix string, page func([]s3.Object) error) error {
	var out []s3.Object
	for _, o := range b.objs {
		if len(o.Key) >= len(prefix) && o.Key[:len(prefix)] == prefix {
			out = append(out, o)
		}
	}
	if len(out) == 0 {
		return nil
	}
	size := b.page
	if size == 0 {
		size = len(out)
	}
	for objs := range slices.Chunk(out, size) {
		if err := page(objs); err != nil {
			return err
		}
	}
	return nil
}

func (b *fakeBucket) Get(_ context.Context, key string) (io.ReadCloser, int64, error) {
	body, ok := b.bodys[key]
	if !ok {
		return nil, 0, io.ErrUnexpectedEOF
	}
	return io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
}

func newIngestor(st store.Store, b Bucket) *Ingestor {
	return &Ingestor{
		S3: b, Store: st, Analyzers: []Analyzer{Rules{}}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Bucket: "timestone-logs", Batch: 25, MaxObjectBytes: 4 << 20,
	}
}

const (
	crashKey   = "crash/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000001.log.gz"
	sessionKey = "log/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000002.log"
)

func newBucket(t *testing.T) *fakeBucket {
	crash := fixture(t, "crash.log")
	session := fixture(t, "session.log.gz")
	mod := time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC)
	return &fakeBucket{
		objs: []s3.Object{
			{Key: crashKey, Size: int64(len(crash)), ETag: "e1", LastModified: mod},
			{Key: sessionKey, Size: int64(len(session)), ETag: "e2", LastModified: mod.Add(time.Minute)},
			// The retired HMAC path is deliberately not indexed.
			{Key: "logs/2026/12/13/crash.log.gz", Size: 10, ETag: "e3", LastModified: mod},
		},
		bodys: map[string][]byte{crashKey: crash, sessionKey: session},
	}
}

func TestPassIndexesAndProcesses(t *testing.T) {
	st := newFakeStore()
	b := newBucket(t)
	ing := newIngestor(st, b)
	ctx := context.Background()

	run, err := ing.Pass(ctx, []string{"crash/", "log/"})
	if err != nil {
		t.Fatalf("first pass: %v", err)
	}
	if run.Scanned != 2 || run.Inserted != 2 || run.Updated != 0 || run.Processed != 2 || run.Failed != 0 {
		t.Fatalf("first pass = %+v", run)
	}
	if _, ok := st.objs["logs/2026/12/13/crash.log.gz"]; ok {
		t.Fatal("the retired logs/ prefix was indexed")
	}
	c := st.crash[crashKey]
	if c.Code != "0xC000001D" || c.Module != "d3d9.dll" || len(c.Backtrace) != 3 {
		t.Fatalf("crash facts = %+v", c)
	}
	s := st.session[sessionKey]
	if s.WindowsBuild != "10.0 build 26100" || s.LogicalCores != 24 {
		t.Fatalf("session facts = %+v", s)
	}
	if len(st.analyses) != 2 {
		t.Fatalf("analyses = %d, want one per object", len(st.analyses))
	}
	for _, a := range st.analyses {
		if a.Analyzer != "rules" || a.AnalyzerVersion != "1" || a.Score != 1 || len(a.Output) == 0 {
			t.Fatalf("analysis = %+v", a)
		}
		if a.ObjectID == crashKey && !bytes.Contains(a.Output, []byte(`"signature":"d3d9.dll+0x3FB124"`)) {
			t.Fatalf("rules output = %s", a.Output)
		}
	}
	if o := st.objs[crashKey]; o.Status != "parsed" || o.Kind != "crash" || !o.Gzip ||
		o.InstallID != "7148ca4a7148ca4a7148ca4a7148ca4a" || o.VersionKey != "0.6.100" ||
		o.Day.Format("2006-01-02") != "2026-12-13" {
		t.Fatalf("object = %+v", o)
	}

	run, err = ing.Pass(ctx, []string{"crash/", "log/"})
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if run != (Run{Scanned: 2}) || st.upserts != 2 {
		t.Fatalf("second pass = %+v, upserts %d, want nothing written", run, st.upserts)
	}
}

func TestPassReindexesAChangedObject(t *testing.T) {
	b := newBucket(t)
	ing := newIngestor(newFakeStore(), b)
	ctx := context.Background()
	prefixes := []string{"crash/", "log/"}
	if _, err := ing.Pass(ctx, prefixes); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	b.objs[0].ETag = "e1b"
	if run, err := ing.Pass(ctx, prefixes); err != nil || run != (Run{Scanned: 2, Updated: 1, Processed: 1}) {
		t.Fatalf("pass after the change = %+v err=%v", run, err)
	}
	if run, err := ing.Pass(ctx, prefixes); err != nil || run != (Run{Scanned: 2}) {
		t.Fatalf("third pass = %+v err=%v", run, err)
	}
}

// A failed object keeps its etag, so the listing no longer rewrites it; the
// due query alone must bring it back.
func TestPassRetriesAFailedObjectItDidNotRewrite(t *testing.T) {
	b := newBucket(t)
	ing := newIngestor(newFakeStore(), b)
	ctx := context.Background()
	prefixes := []string{"crash/", "log/"}
	body := b.bodys[crashKey]
	delete(b.bodys, crashKey)
	if run, err := ing.Pass(ctx, prefixes); err != nil || run.Failed != 1 {
		t.Fatalf("first pass = %+v err=%v", run, err)
	}
	b.bodys[crashKey] = body
	if run, err := ing.Pass(ctx, prefixes); err != nil || run != (Run{Scanned: 2, Processed: 1}) {
		t.Fatalf("second pass = %+v err=%v", run, err)
	}
}

func TestPassIndexesEveryPage(t *testing.T) {
	b := newBucket(t)
	// A second log, so that log/ takes two pages.
	const secondKey = "log/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000005.log"
	second := b.objs[1]
	second.Key = secondKey
	b.objs = append(b.objs, second)
	b.bodys[secondKey] = b.bodys[sessionKey]
	b.page = 1
	run, err := newIngestor(newFakeStore(), b).Pass(context.Background(), []string{"crash/", "log/"})
	if err != nil || run != (Run{Scanned: 3, Inserted: 3, Processed: 3}) {
		t.Fatalf("pass = %+v err=%v", run, err)
	}
}

func TestPassIndexesAndParsesReplays(t *testing.T) {
	const (
		desyncKey = "desync/0.6.107/2026-12-21/0123456789abcdef-g42-7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000006-auto.tsr.gz"
		replayKey = "crash/0.6.103/2026-12-16/b6f5b35149e936fff43b6a2642496a63-580dabdf-ec5b-4a0d-895b-bf037fda5908.tsr"
	)
	header := replayHeader(t)
	gz := gzipBytes(t, header)
	mod := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
	st := newFakeStore()
	b := &fakeBucket{
		objs: []s3.Object{
			{Key: desyncKey, Size: int64(len(gz)), ETag: "e1", LastModified: mod},
			{Key: replayKey, Size: int64(len(header)), ETag: "e2", LastModified: mod.Add(time.Minute)},
		},
		bodys: map[string][]byte{desyncKey: gz, replayKey: header},
	}
	run, err := newIngestor(st, b).Pass(context.Background(), []string{"desync/", "crash/"})
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if run.Scanned != 2 || run.Processed != 2 || run.Failed != 0 {
		t.Fatalf("pass = %+v, failures %v", run, st.failures)
	}
	if o := st.objs[desyncKey]; o.Kind != "desync" || o.InstallID != "7148ca4a7148ca4a7148ca4a7148ca4a" || o.Status != "parsed" || !o.Gzip {
		t.Fatalf("desync object = %+v", o)
	}
	if o := st.objs[replayKey]; o.Kind != "crashreplay" || o.InstallID != "b6f5b35149e936fff43b6a2642496a63" || o.Status != "parsed" || o.Gzip {
		t.Fatalf("crash replay object = %+v", o)
	}
	for _, key := range []string{desyncKey, replayKey} {
		f := st.replay[key]
		if f.DesyncFrame != 1234 || f.Chars != [2][3]int{{1, 21, 30}, {0, 2, 35}} || f.MatchID != "0123456789abcdef" {
			t.Fatalf("%s: replay facts = %+v", key, f)
		}
	}
	if len(st.analyses) != 0 {
		t.Fatalf("analyses = %+v, want none for replays", st.analyses)
	}
}

func TestPassMarksBadReplayFailed(t *testing.T) {
	const key = "desync/0.6.107/2026-12-21/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000007.tsr.gz"
	gz := gzipBytes(t, []byte("not a replay"))
	st := newFakeStore()
	b := &fakeBucket{
		objs:  []s3.Object{{Key: key, Size: int64(len(gz)), ETag: "e1", LastModified: time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)}},
		bodys: map[string][]byte{key: gz},
	}
	run, err := newIngestor(st, b).Pass(context.Background(), []string{"desync/"})
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if run.Failed != 1 || st.failures[key] != "no replay header" {
		t.Fatalf("pass = %+v, last_error = %q", run, st.failures[key])
	}
}

func TestPassDrainsMoreThanOneBatch(t *testing.T) {
	st := newFakeStore()
	b := newBucket(t)
	ing := newIngestor(st, b)
	ing.Batch = 1
	run, err := ing.Pass(context.Background(), []string{"crash/", "log/"})
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if run.Processed != 2 || run.Failed != 0 {
		t.Fatalf("pass = %+v, want both objects processed in one pass", run)
	}
}

func TestPassMarksFailuresAndKeepsGoing(t *testing.T) {
	st := newFakeStore()
	b := newBucket(t)
	// A body that is not gzip but claims to be, and one that is over the cap.
	b.bodys[crashKey] = []byte{0x1f, 0x8b, 0x00}
	b.objs[0].Size = 3
	ing := newIngestor(st, b)
	ing.MaxObjectBytes = int64(len(b.bodys[sessionKey])) - 1

	run, err := ing.Pass(context.Background(), []string{"crash/", "log/"})
	if err != nil {
		t.Fatalf("Pass returned an error for per-object failures: %v", err)
	}
	if run.Failed != 2 || run.Processed != 0 {
		t.Fatalf("pass = %+v", run)
	}
	if got := st.failures[crashKey]; got == "" || got[:9] != "bad-gzip:" {
		t.Fatalf("crash last_error = %q, want bad-gzip: ...", got)
	}
	if got := st.failures[sessionKey]; got != "too-large" {
		t.Fatalf("session last_error = %q, want too-large", got)
	}
}

func TestPassProcessesBodyOver16MiB(t *testing.T) {
	st := newFakeStore()
	b := newBucket(t)
	const bigKey = "log/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000003.log.gz"
	filler := []byte("info filler line, large log\n")
	body := append(fixture(t, "session.log"), bytes.Repeat(filler, 17<<20/len(filler)+1)...)
	if len(body) <= 17<<20 {
		t.Fatalf("body is %d bytes, want over 17 MiB", len(body))
	}
	gz := gzipBytes(t, body)
	b.objs = append(b.objs, s3.Object{Key: bigKey, Size: int64(len(gz)), ETag: "e4", LastModified: b.objs[1].LastModified.Add(time.Minute)})
	b.bodys[bigKey] = gz
	ing := newIngestor(st, b)

	run, err := ing.Pass(context.Background(), []string{"crash/", "log/"})
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if run.Failed != 0 || run.Processed != 3 {
		t.Fatalf("pass = %+v, failures %v", run, st.failures)
	}
	if o := st.objs[bigKey]; o.Status != "parsed" {
		t.Fatalf("object status = %q, want parsed", o.Status)
	}
	if s := st.session[bigKey]; s.WindowsBuild != "10.0 build 26100" || s.LineCount <= 500000 {
		t.Fatalf("session facts = windows %q lines %d", s.WindowsBuild, s.LineCount)
	}
}

func TestPassFailsOverDecompressedCap(t *testing.T) {
	st := newFakeStore()
	const key = "log/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000004.log.gz"
	gz := gzipBytes(t, bytes.Repeat([]byte("x\n"), 1<<20))
	b := &fakeBucket{
		objs:  []s3.Object{{Key: key, Size: int64(len(gz)), ETag: "e1", LastModified: time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC)}},
		bodys: map[string][]byte{key: gz},
	}
	ing := newIngestor(st, b)
	ing.MaxDecompressed = 1 << 20

	run, err := ing.Pass(context.Background(), []string{"log/"})
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if run.Failed != 1 {
		t.Fatalf("pass = %+v", run)
	}
	if got := st.failures[key]; got != "decompressed body over 1 MiB" {
		t.Fatalf("last_error = %q", got)
	}
}

func TestAnalyzerErrorDoesNotFailTheObject(t *testing.T) {
	st := newFakeStore()
	b := newBucket(t)
	ing := newIngestor(st, b)
	ing.Analyzers = []Analyzer{zapAnalyzer{}, Rules{}}

	if _, err := ing.Pass(context.Background(), []string{"crash/", "log/"}); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if o := st.objs[crashKey]; o.Status != "parsed" {
		t.Fatalf("object status = %q, want parsed", o.Status)
	}
	if len(st.analyses) != 2 {
		t.Fatalf("analyses = %d, want the rules output for both objects", len(st.analyses))
	}
}

type zapAnalyzer struct{}

func (zapAnalyzer) Name() string    { return "zap" }
func (zapAnalyzer) Version() string { return "1" }
func (zapAnalyzer) Analyze(context.Context, store.Object, *store.CrashFacts, *store.SessionFacts, []byte) (store.Analysis, error) {
	return store.Analysis{}, io.ErrUnexpectedEOF
}

// TestPassAgainstPostgres runs one pass against the scratch database from the
// working conventions, in its own schema so the store package's tests can run
// at the same time.
func TestPassAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, `DROP SCHEMA IF EXISTS loader_it CASCADE; CREATE SCHEMA loader_it`); err != nil {
		t.Fatalf("create schema: %v", err)
	}

	scoped := dsn + "&search_path=loader_it"
	if !strings.Contains(dsn, "?") {
		scoped = dsn + "?search_path=loader_it"
	}
	st, err := store.NewPG(ctx, scoped)
	if err != nil {
		t.Fatalf("NewPG: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	run, err := newIngestor(st, newBucket(t)).Pass(ctx, []string{"crash/", "log/"})
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if run.Processed != 2 || run.Failed != 0 || run.Inserted != 2 {
		t.Fatalf("pass = %+v", run)
	}
	dst, err := st.Stats(ctx)
	if err != nil || dst != (store.Stats{Objects: 2, Parsed: 2}) {
		t.Fatalf("stats = %+v err=%v", dst, err)
	}
	objs, err := st.ListObjects(ctx, store.Filter{Kind: "crash"})
	if err != nil || len(objs) != 1 {
		t.Fatalf("list = %+v err=%v", objs, err)
	}
	c, ok, err := st.GetCrashFacts(ctx, objs[0].ID)
	if err != nil || !ok || c.Module != "d3d9.dll" || len(c.Backtrace) != 3 || c.Registers["R8"] != "0000000000000006" {
		t.Fatalf("crash facts = %+v ok=%v err=%v", c, ok, err)
	}
	sobs, err := st.ListObjects(ctx, store.Filter{Kind: "log"})
	if err != nil || len(sobs) != 1 {
		t.Fatalf("log list = %+v err=%v", sobs, err)
	}
	sf, ok, err := st.GetSessionFacts(ctx, sobs[0].ID)
	if err != nil || !ok || sf.WindowsBuild != "10.0 build 26100" || sf.StartedAt == nil {
		t.Fatalf("session facts = %+v ok=%v err=%v", sf, ok, err)
	}

	// A second pass finds nothing new and processes nothing.
	run, err = newIngestor(st, newBucket(t)).Pass(ctx, []string{"crash/", "log/"})
	if err != nil || run.Inserted != 0 || run.Updated != 0 || run.Processed != 0 {
		t.Fatalf("second pass = %+v err=%v", run, err)
	}
}
