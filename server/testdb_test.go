package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// newManagerForTest builds a PostgreSQL-backed Manager for tests, following the
// repo-wide convention: skip (not fail) when no database is configured or
// reachable, so `go test ./...` stays green on machines without PG. Once
// config+connectivity are proven, any remaining constructor error is treated as
// a real failure instead of being masked by a skip.
func newManagerForTest(t *testing.T) *Manager {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	probe, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	probe.Close()
	// NewManager re-resolves the config; pin the proven DSN so the second
	// resolution is deterministic.
	t.Setenv("ARTEX_PG_DSN", dsn)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager failed with a reachable database: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}
