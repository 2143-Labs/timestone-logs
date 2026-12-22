package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestConnectWithRetryRetriesUntilItSucceeds(t *testing.T) {
	calls := 0
	err := connectWithRetry(context.Background(), time.Millisecond, func() error {
		calls++
		if calls < 3 {
			return errors.New("connection refused")
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("err = %v after %d calls, want nil after 3", err, calls)
	}
}

func TestConnectWithRetryStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	err := connectWithRetry(ctx, time.Hour, func() error {
		calls++
		return errors.New("connection refused")
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("err = %v after %d calls, want context.Canceled after 1", err, calls)
	}
}
