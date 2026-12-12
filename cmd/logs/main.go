// Command logs is both halves of the upload pipeline: `logs serve` answers
// signed uploads and the review UI, `logs ship` drains the spool to SeaweedFS.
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
	"github.com/2143-Labs/timestone-logs/internal/ship"
	"github.com/2143-Labs/timestone-logs/internal/sig"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		if err := runServe(); err != nil {
			slog.Error("serve stopped", "error", err)
			os.Exit(1)
		}
	case "ship":
		if err := runShip(); err != nil {
			slog.Error("ship stopped", "error", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "usage: logs [serve|ship]\n")
		os.Exit(2)
	}
}

func runServe() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := app.LoadConfig()
	if err != nil {
		return err
	}
	ring, err := sig.LoadRing(cfg.KeysFile)
	if err != nil {
		return err
	}
	st, err := store.NewPG(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	s3c, err := s3.New(ctx, cfg.S3Endpoint, cfg.S3Region, cfg.S3AccessKey, cfg.S3SecretKey, cfg.S3Bucket)
	if err != nil {
		return err
	}
	srv, err := app.NewServer(cfg, app.Options{Ring: ring, Store: st, S3: s3c})
	if err != nil {
		return err
	}

	public := &http.Server{
		Addr:              net.JoinHostPort("", cfg.Port),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	internal := &http.Server{
		Addr:              cfg.InternalAddr,
		Handler:           srv.InternalHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Refresh the cached S3 status in the background: /readyz must never wait on
	// the tunnel, because an unreachable SeaweedFS is a state this service is
	// designed to ride out (uploads spool, the shipper retries).
	go srv.WatchS3(ctx, 30*time.Second)

	errs := make(chan error, 2)
	go func() {
		slog.Info("serving uploads", "addr", public.Addr, "logs", cfg.LogsHost, "review", cfg.ReviewHost)
		if err := public.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs <- err
		}
	}()
	go func() {
		slog.Info("serving internal api", "addr", internal.Addr)
		if err := internal.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
	_ = internal.Shutdown(shutdownCtx)
	return nil
}

func runShip() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	env, err := ship.LoadEnv()
	if err != nil {
		return err
	}
	s3c, err := s3.New(ctx, env.Endpoint, env.Region, env.AccessKey, env.SecretKey, env.Bucket)
	if err != nil {
		return err
	}
	sh, err := ship.New(ship.Config{
		InternalURL: env.InternalURL,
		Token:       env.Token,
		Poll:        env.Poll,
		S3:          s3c,
	})
	if err != nil {
		return err
	}
	slog.Info("shipping spool", "internal", env.InternalURL, "bucket", env.Bucket, "poll", env.Poll)
	return sh.Run(ctx)
}
