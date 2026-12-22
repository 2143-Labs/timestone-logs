// Command logloader indexes R2 objects into Postgres, extracts facts from each
// body and records analyses. `logloader load` runs one pass and exits; --every
// loops.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/loader"
	"github.com/2143-Labs/timestone-logs/internal/s3"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

const usage = "usage: logloader load [--every=0] [--batch=25] [--prefixes=crash/,log/,desync/] [--max-list=50000] [--max-object-bytes=4194304]"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if len(os.Args) < 2 || os.Args[1] != "load" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	every := fs.Duration("every", 0, "loop with this interval; 0 runs one pass")
	batch := fs.Int("batch", 25, "objects fetched per due query")
	prefixes := fs.String("prefixes", "crash/,log/,desync/", "comma-separated key prefixes to index")
	maxList := fs.Int("max-list", 50000, "fail the pass when a prefix holds more objects")
	maxObject := fs.Int64("max-object-bytes", 4<<20, "mark larger objects failed (too-large)")
	_ = fs.Parse(os.Args[2:])

	if err := run(*every, *batch, strings.Split(*prefixes, ","), *maxList, *maxObject); err != nil {
		slog.Error("logloader stopped", "error", err)
		os.Exit(1)
	}
}

func run(every time.Duration, batch int, prefixes []string, maxList int, maxObject int64) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var missing []string
	get := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}
	endpoint, region, bucket := get("S3_ENDPOINT"), get("S3_REGION"), get("S3_BUCKET")
	access, secret, dsn := get("S3_ACCESS_KEY"), get("S3_SECRET_KEY"), get("DATABASE_URL")
	if len(missing) > 0 {
		return fmt.Errorf("missing required environment variable(s): %s", strings.Join(missing, ", "))
	}

	// A freshly started pod cannot reach the database for its first seconds:
	// the node's network policy chains are programmed asynchronously, so the
	// first connection is refused. One-shot mode reports that; loop mode
	// retries, because a Deployment is restarted far less often than a pass.
	connect := func() (*store.PGStore, *s3.Client, error) {
		st, err := store.NewPG(ctx, dsn)
		if err != nil {
			return nil, nil, err
		}
		if err := st.Migrate(ctx); err != nil {
			st.Close()
			return nil, nil, err
		}
		s3c, err := s3.New(ctx, endpoint, region, access, secret, bucket)
		if err != nil {
			st.Close()
			return nil, nil, err
		}
		return st, s3c, nil
	}
	var st *store.PGStore
	var s3c *s3.Client
	if every > 0 {
		retryAfter := min(every, 15*time.Second)
		for {
			var err error
			if st, s3c, err = connect(); err == nil {
				break
			}
			slog.Warn("startup: not reachable yet, retrying", "error", err, "in", retryAfter)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(retryAfter):
			}
		}
	} else {
		var err error
		if st, s3c, err = connect(); err != nil {
			return err
		}
	}
	defer st.Close()

	analyzers := []loader.Analyzer{loader.Rules{}}
	if url := strings.TrimSpace(os.Getenv("LOGLOADER_MODEL_URL")); url != "" {
		name := strings.TrimSpace(os.Getenv("LOGLOADER_MODEL_NAME"))
		if name == "" {
			name = "model"
		}
		analyzers = append(analyzers, loader.NewHTTPModel(url, name))
	}
	ing := &loader.Ingestor{
		S3: s3c, Store: st, Analyzers: analyzers, Log: slog.Default(), Bucket: bucket,
		Batch: batch, MaxList: maxList, MaxObjectBytes: maxObject,
	}

	pass := func() error {
		r, err := ing.Pass(ctx, prefixes)
		slog.Info("pass", "scanned", r.Scanned, "inserted", r.Inserted, "updated", r.Updated,
			"processed", r.Processed, "failed", r.Failed)
		return err
	}
	if every <= 0 {
		return pass()
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := pass(); err != nil {
			slog.Error("pass failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
