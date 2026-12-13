// Package loader indexes the objects upstream's Worker writes to R2, extracts
// crash and session facts from each body and records analyses over them.
package loader

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/s3"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

// keyRE is the Worker's key layout (tools/log_worker/worker.js upstream):
// <kind>/<version>/<YYYY-MM-DD>/<install>-<uuid>.log[.gz]. The version keeps
// only digits and dots and falls back to "unknown"; an install id that is not
// 32 hex characters is stored as "anonymous".
var keyRE = regexp.MustCompile(`^(crash|log)/([0-9.]+|unknown)/(\d{4}-\d{2}-\d{2})/([0-9a-f]{32}|anonymous)-[0-9a-f-]{36}\.log(\.gz)?$`)

// ParseKey splits a Worker key into its segments.
func ParseKey(key string) (kind, version, install string, day time.Time, err error) {
	m := keyRE.FindStringSubmatch(key)
	if m == nil {
		return "", "", "", time.Time{}, fmt.Errorf("loader: %q is not a Worker key", key)
	}
	day, err = time.Parse("2006-01-02", m[3])
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("loader: %q: %w", key, err)
	}
	return m[1], m[2], m[4], day, nil
}

// maxDecompressed bounds a gunzipped body, so a small bomb cannot exhaust the
// pod's memory.
const maxDecompressed = 16 << 20

// Decompress gunzips raw when it starts with the gzip magic, else returns it.
func Decompress(raw []byte) ([]byte, error) {
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return raw, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxDecompressed+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxDecompressed {
		return nil, errors.New("decompressed body over 16 MiB")
	}
	return out, nil
}

// Bucket is the part of the S3 client the ingestor uses.
type Bucket interface {
	List(ctx context.Context, prefix string, max int) ([]s3.Object, error)
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
}

// Ingestor runs passes: index the listing, then process what is due.
type Ingestor struct {
	S3             Bucket
	Store          store.Store
	Analyzers      []Analyzer
	Log            *slog.Logger
	Bucket         string
	Batch, MaxList int
	MaxObjectBytes int64
}

// Run counts one pass.
type Run struct{ Scanned, Inserted, Updated, Processed, Failed int }

// Pass indexes every object under prefixes, then processes every due object,
// Batch at a time. A listing or database error ends the pass with an error; a
// bad object is marked failed and the pass continues.
func (i *Ingestor) Pass(ctx context.Context, prefixes []string) (Run, error) {
	var run Run
	for _, prefix := range prefixes {
		objs, err := i.S3.List(ctx, prefix, i.MaxList)
		if err != nil {
			return run, err
		}
		for _, o := range objs {
			run.Scanned++
			kind, version, install, day, err := ParseKey(o.Key)
			if err != nil {
				i.Log.Warn("skipping key", "key", o.Key)
				continue
			}
			_, created, err := i.Store.UpsertObject(ctx, store.Object{
				Bucket: i.Bucket, Key: o.Key, ETag: o.ETag, Kind: kind, VersionKey: version,
				InstallID: install, Day: day, SizeBytes: o.Size, LastModified: o.LastModified,
				Gzip: strings.HasSuffix(o.Key, ".gz"),
			})
			if err != nil {
				return run, err
			}
			if created {
				run.Inserted++
			} else {
				run.Updated++
			}
		}
	}

	// Drain the queue. An object that fails stays due (until it runs out of
	// attempts), so it is tried at most once per pass.
	tried := map[string]bool{}
	for {
		due, err := i.Store.Due(ctx, i.Batch)
		if err != nil {
			return run, err
		}
		progressed := false
		for _, o := range due {
			if tried[o.ID] {
				continue
			}
			tried[o.ID], progressed = true, true
			if err := i.process(ctx, o); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return run, err
				}
				run.Failed++
				i.Log.Warn("object failed", "key", o.Key, "error", err)
				if merr := i.Store.MarkFailed(ctx, o.ID, err.Error()); merr != nil {
					return run, merr
				}
				continue
			}
			run.Processed++
		}
		if !progressed {
			return run, nil
		}
	}
}

// process parses one object and records its facts and analyses.
func (i *Ingestor) process(ctx context.Context, o store.Object) error {
	limit := i.MaxObjectBytes
	if limit <= 0 {
		limit = maxDecompressed
	}
	if o.SizeBytes > limit {
		return errors.New("too-large")
	}
	rc, _, err := i.S3.Get(ctx, o.Key)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(rc, limit+1))
	rc.Close()
	if err != nil {
		return fmt.Errorf("read %s: %w", o.Key, err)
	}
	if int64(len(raw)) > limit {
		return errors.New("too-large")
	}
	body, err := Decompress(raw)
	if err != nil {
		return fmt.Errorf("bad-gzip: %w", err)
	}

	var crash *store.CrashFacts
	var session *store.SessionFacts
	switch o.Kind {
	case "crash":
		f, err := ParseCrash(body)
		if err != nil {
			return err
		}
		f.ObjectID = o.ID
		if err := i.Store.SaveCrashFacts(ctx, f); err != nil {
			return err
		}
		crash = &f
	case "log":
		f, err := ParseSession(body)
		if err != nil {
			return err
		}
		f.ObjectID = o.ID
		if err := i.Store.SaveSessionFacts(ctx, f); err != nil {
			return err
		}
		session = &f
	default:
		return fmt.Errorf("unknown kind %q", o.Kind)
	}

	for _, a := range i.Analyzers {
		out, err := a.Analyze(ctx, o, crash, session, body)
		if err != nil {
			i.Log.Warn("analyzer failed", "analyzer", a.Name(), "key", o.Key, "error", err)
			continue
		}
		out.ObjectID, out.Analyzer, out.AnalyzerVersion = o.ID, a.Name(), a.Version()
		if err := i.Store.SaveAnalysis(ctx, out); err != nil {
			return err
		}
	}
	return i.Store.MarkParsed(ctx, o.ID)
}
