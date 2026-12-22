// Command logs serves the admin review UI for crash and session logs indexed
// from R2.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/app"
	"github.com/2143-Labs/timestone-logs/internal/s3"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cmd := "serve"
	if len(os.Args) > 1 && os.Args[1] != "" && os.Args[1][0] != '-' {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		if err := runServe(); err != nil {
			slog.Error("serve stopped", "error", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "usage: logs serve\n")
		os.Exit(2)
	}
}

// connectWithRetry calls connect until it succeeds, waiting interval between
// tries. A freshly started pod cannot reach the database for its first
// seconds: the node programs this namespace's network-policy chains
// asynchronously, so the first connection is refused. It returns nil once
// connect succeeded and ctx.Err() when the context is cancelled.
func connectWithRetry(ctx context.Context, interval time.Duration, connect func() error) error {
	for {
		err := connect()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		slog.Warn("startup: database not reachable yet, retrying", "error", err, "in", interval.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func runServe() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := app.LoadConfig()
	if err != nil {
		return err
	}
	var st *store.PGStore
	if err := connectWithRetry(ctx, 2*time.Second, func() error {
		var err error
		st, err = store.NewPG(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		if err := st.Migrate(ctx); err != nil {
			st.Close()
			return err
		}
		return nil
	}); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	defer st.Close()
	s3c, err := s3.New(ctx, cfg.S3Endpoint, cfg.S3Region, cfg.S3AccessKey, cfg.S3SecretKey, cfg.S3Bucket)
	if err != nil {
		return err
	}
	srv, err := app.NewServer(cfg, app.Options{Store: st, S3: s3c})
	if err != nil {
		return err
	}

	public := &http.Server{
		Addr:              net.JoinHostPort("", cfg.Port),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Refresh the cached S3 status in the background: /readyz must never wait on
	// the object store, because an R2 outage only breaks the raw-body links.
	go srv.WatchS3(ctx, 30*time.Second)

	errs := make(chan error, 1)
	go func() {
		slog.Info("serving review", "addr", public.Addr, "review", cfg.ReviewHost)
		if err := public.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs <- err
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errs:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = public.Shutdown(shutdownCtx)
	return nil
}
