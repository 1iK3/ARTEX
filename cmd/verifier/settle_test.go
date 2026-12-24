package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWaitTraceSettleStableAfterGrowth(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "traces.jsonl")
	if err := os.WriteFile(p, []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- waitTraceSettle(ctx, p, 50*time.Millisecond)
	}()
	// keep it growing for a while, then stop
	for i := 0; i < 4; i++ {
		time.Sleep(60 * time.Millisecond)
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("more\n")
		_ = f.Close()
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("settle err: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitTraceSettle did not return after file stopped growing")
	}
}

func TestWaitTraceSettleMissingFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p := filepath.Join(t.TempDir(), "nope.jsonl")
	if err := waitTraceSettle(ctx, p, 50*time.Millisecond); err != nil {
		t.Fatalf("missing file should settle: %v", err)
	}
}

func TestWaitTraceSettleTimeout(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "traces.jsonl")
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- waitTraceSettle(ctx, p, 50*time.Millisecond)
	}()
	// keep growing forever
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o644)
				_, _ = f.WriteString("more\n")
				_ = f.Close()
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected timeout error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not time out")
	}
}
