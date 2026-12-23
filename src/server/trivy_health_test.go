package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrivyHealthCheckFreshnessStates(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
	if got := TrivyHealthCheck(dataDir, now); got != "error" {
		t.Fatalf("missing database status = %q, want error", got)
	}
	directory := filepath.Join(dataDir, "security", "trivy")
	if err := os.MkdirAll(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "trivy.db"), []byte("db"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "metadata.json"), []byte(`{"NextUpdate":"2026-05-05T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(directory, ".last_updated")
	if err := os.WriteFile(marker, []byte(now.Add(-24*time.Hour).Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := TrivyHealthCheck(dataDir, now); got != "ok" {
		t.Fatalf("fresh database status = %q, want ok", got)
	}
	if err := os.WriteFile(marker, []byte(now.Add(-73*time.Hour).Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := TrivyHealthCheck(dataDir, now); got != "degraded" {
		t.Fatalf("stale database status = %q, want degraded", got)
	}
}
