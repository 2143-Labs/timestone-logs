// Package loader indexes the objects upstream's Worker writes to R2, extracts
// crash and session facts from each body and records analyses over them.
package loader

import (
	"bufio"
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

// keyRE matches crash and session-log keys, the Worker's layout
// (tools/log_worker/worker.js upstream):
// <crash|log>/<version>/<YYYY-MM-DD>/<install>-<uuid>[-manual|-auto].log[.gz].
// The version falls back to "unknown"; an install id that is not 32 hex
// characters is stored as "anonymous". The -manual/-auto ending comes from the
// Worker's x-timestone-sent header; older names have none.
var keyRE = regexp.MustCompile(`^(crash|log)/([0-9.a-z]{1,16})/(\d{4}-\d{2}-\d{2})/([0-9a-f]{32}|anonymous)-[0-9a-f-]{36}(?:-(?:manual|auto))?\.log(?:\.gz)?$`)

// replayKeyRE matches replay keys:
// <desync|crash>/<version>/<YYYY-MM-DD>/[<match16>-g<game>-]<install>-<uuid>[-manual|-auto].tsr[.gz].
// A desync key may begin with its netplay match; a crash replay lives under
// crash/ with .tsr.
var replayKeyRE = regexp.MustCompile(`^(desync|crash)/([0-9.a-z]{1,16})/(\d{4}-\d{2}-\d{2})/(?:[0-9a-f]{16}-g\d+-)?([0-9a-f]{32}|anonymous)-[0-9a-f-]{36}(?:-(?:manual|auto))?\.tsr(?:\.gz)?$`)

// ParseKey splits a Worker key into its segments. The kind is "crash" or "log"
// for a text log, "desync" for a replay under desync/ and "crashreplay" for a
// replay under crash/.
func ParseKey(key string) (kind, version, install string, day time.Time, err error) {
	m := keyRE.FindStringSubmatch(key)
	if m == nil {
		m = replayKeyRE.FindStringSubmatch(key)
		if m == nil {
			return "", "", "", time.Time{}, fmt.Errorf("loader: %q is not a Worker key", key)
		}
		if m[1] == "crash" {
			m[1] = "crashreplay"
		}
	}
	day, err = time.Parse("2006-01-02", m[3])
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("loader: %q: %w", key, err)
	}
	return m[1], m[2], m[4], day, nil
}

const (
	// defaultMaxObjectBytes bounds a stored (possibly gzipped) body when
	// Ingestor.MaxObjectBytes is unset.
	defaultMaxObjectBytes = 4 << 20
	// maxDecompressed bounds a gunzipped body, so a small bomb cannot keep the
	// pod busy indefinitely. Bodies are streamed, so this costs no memory.
	maxDecompressed = 256 << 20
)

// errTooLarge marks a stored body over the raw byte limit.
var errTooLarge = errors.New("too-large")

// gzipErr marks an error from the gzip decoder, so it is reported as bad-gzip.
type gzipErr struct{ err error }

func (e gzipErr) Error() string { return e.err.Error() }
func (e gzipErr) Unwrap() error { return e.err }

// rawBodyReader counts the stored bytes and fails past limit.
type rawBodyReader struct {
	r     io.Reader
	limit int64
	n     int64
	key   string
}

func (b *rawBodyReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.n > b.limit {
		return n, errTooLarge
	}
	if err != nil && err != io.EOF {
		return n, fmt.Errorf("read %s: %w", b.key, err)
	}
	return n, err
}

// capReader fails once more than limit plaintext bytes have been read.
type capReader struct {
	r        io.Reader
	limit, n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return n, fmt.Errorf("decompressed body over %d MiB", (c.limit+(1<<20)-1)>>20)
	}
	return n, err
}

// gzipReader tags decoder errors as gzipErr.
type gzipReader struct{ zr *gzip.Reader }

func (g *gzipReader) Read(p []byte) (int, error) {
	n, err := g.zr.Read(p)
	if err != nil && err != io.EOF {
		return n, gzipErr{err}
	}
	return n, err
}

// bodyCloser closes every layer of an opened body.
type bodyCloser struct {
	io.Reader
	closers []io.Closer
}

func (b *bodyCloser) Close() error {
	for _, c := range b.closers {
		c.Close()
	}
	return nil
}

// headTee passes reads through and keeps the first max bytes.
type headTee struct {
	r   io.Reader
	max int
	buf []byte
}

func (h *headTee) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if room := h.max - len(h.buf); room > 0 && n > 0 {
		h.buf = append(h.buf, p[:min(n, room)]...)
	}
	return n, err
}

// openBody returns the plaintext stream of a stored body: gunzip when the
// bytes start with 1f 8b, otherwise pass them through. Raw bytes past
// rawLimit fail with errTooLarge; decompressed bytes past maxDec fail with an
// error naming that limit. Callers must Close the result.
func openBody(rc io.ReadCloser, key string, rawLimit, maxDec int64) (io.ReadCloser, error) {
	raw := &rawBodyReader{r: rc, limit: rawLimit, key: key}
	br := bufio.NewReader(raw)
	magic, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return nil, err
	}
	r := io.Reader(br)
	closers := []io.Closer{rc}
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("bad-gzip: %w", err)
		}
		r = &gzipReader{zr: zr}
		closers = append([]io.Closer{zr}, closers...)
	}
	return &bodyCloser{Reader: &capReader{r: r, limit: maxDec}, closers: closers}, nil
}

// classifyErr turns a body read error into the failure recorded on the object.
func classifyErr(err error) error {
	// A raw over-limit read inside gzip surfaces wrapped in gzipErr.
	if errors.Is(err, errTooLarge) {
		return errTooLarge
	}
	var ge gzipErr
	if errors.As(err, &ge) {
		return fmt.Errorf("bad-gzip: %w", ge.err)
	}
	return err
}

// Bucket is the part of the S3 client the ingestor uses.
type Bucket interface {
	List(ctx context.Context, prefix string, page func([]s3.Object) error) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
}

// Ingestor runs passes: index the listing, then process what is due.
type Ingestor struct {
	S3             Bucket
	Store          store.Store
	Analyzers      []Analyzer
	Log            *slog.Logger
	Bucket         string
	Batch          int
	MaxObjectBytes int64
	// MaxDecompressed bounds the plaintext of one body; 0 means maxDecompressed.
	MaxDecompressed int64
}

// Run counts one pass.
type Run struct{ Scanned, Inserted, Updated, Processed, Failed int }

// Pass lists every object under prefixes, writes only those that are new or
// whose etag changed, then processes every due object, Batch at a time. A
// listing or database error ends the pass with an error, and the pages indexed
// before it stay indexed; a bad object is marked failed and the pass continues.
func (i *Ingestor) Pass(ctx context.Context, prefixes []string) (Run, error) {
	var run Run
	for _, prefix := range prefixes {
		err := i.S3.List(ctx, prefix, func(objs []s3.Object) error {
			keys := make([]string, len(objs))
			for n, o := range objs {
				keys[n] = o.Key
			}
			known, err := i.Store.KnownETags(ctx, i.Bucket, keys)
			if err != nil {
				return err
			}
			for _, o := range objs {
				run.Scanned++
				if etag, ok := known[o.Key]; ok && etag == o.ETag {
					continue
				}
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
					return err
				}
				if created {
					run.Inserted++
				} else {
					run.Updated++
				}
			}
			return nil
		})
		if err != nil {
			return run, err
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

// process streams one object, parses it and records its facts and analyses.
func (i *Ingestor) process(ctx context.Context, o store.Object) error {
	limit := i.MaxObjectBytes
	if limit <= 0 {
		limit = defaultMaxObjectBytes
	}
	maxDec := i.MaxDecompressed
	if maxDec <= 0 {
		maxDec = maxDecompressed
	}
	if o.SizeBytes > limit {
		return errTooLarge
	}
	rc, _, err := i.S3.Get(ctx, o.Key)
	if err != nil {
		return err
	}
	body, err := openBody(rc, o.Key, limit, maxDec)
	if err != nil {
		rc.Close()
		return classifyErr(err)
	}
	defer body.Close()
	head := &headTee{r: body, max: bodyHeadBytes}

	var crash *store.CrashFacts
	var session *store.SessionFacts
	switch o.Kind {
	case "crash":
		f, err := ParseCrash(head)
		if err != nil {
			return classifyErr(err)
		}
		f.ObjectID = o.ID
		if err := i.Store.SaveCrashFacts(ctx, f); err != nil {
			return err
		}
		crash = &f
	case "log":
		f, err := ParseSession(head)
		if err != nil {
			return classifyErr(err)
		}
		f.ObjectID = o.ID
		if err := i.Store.SaveSessionFacts(ctx, f); err != nil {
			return err
		}
		session = &f
	case "desync", "crashreplay":
		f, err := ParseReplay(head)
		if err != nil {
			return classifyErr(err)
		}
		f.ObjectID = o.ID
		if err := i.Store.SaveReplayFacts(ctx, f); err != nil {
			return err
		}
		// The analyzers read text logs; a replay has only its header facts.
		return i.Store.MarkParsed(ctx, o.ID)
	default:
		return fmt.Errorf("unknown kind %q", o.Kind)
	}

	for _, a := range i.Analyzers {
		out, err := a.Analyze(ctx, o, crash, session, head.buf)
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
