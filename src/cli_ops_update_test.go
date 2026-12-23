package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestPrintPersistedUpdateStatusUsesFreshLocalStateAndTaskFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	db, err := store.ConnectWithDBDir("sqlite", path, "", "", filepath.Join(filepath.Dir(path), "backups"))
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema() error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.SaveUpdateCheckState(store.UpdateCheckState{
		Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("SaveUpdateCheckState() error = %v", err)
	}
	if err := db.SaveSchedulerTask(store.SchedulerTask{
		ID: "update_check", Name: "Update check", TaskType: "global", Enabled: true, Schedule: "0 6 * * *", LastStatus: "failed", LastError: "network error",
	}); err != nil {
		t.Fatalf("SaveSchedulerTask() error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	output := captureUpdateStatusOutput(t, func() {
		printPersistedUpdateStatus(&config.Config{Database: config.DatabaseConfig{Driver: "sqlite", Name: path}}, "v1.2.3", now)
	})
	if !strings.Contains(output, "Update: available (1.2.4)") {
		t.Fatalf("status output lacks fresh update result: %s", output)
	}
	if !strings.Contains(output, "Update check task: failed; showing last successful result") {
		t.Fatalf("status output lacks scheduler failure state: %s", output)
	}
}

func TestPrintPersistedUpdateStatusReportsStaleOrMissingStateAsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	db, err := store.ConnectWithDBDir("sqlite", path, "", "", filepath.Join(filepath.Dir(path), "backups"))
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema() error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.SaveUpdateCheckState(store.UpdateCheckState{
		Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: now.Add(-49 * time.Hour),
	}); err != nil {
		t.Fatalf("SaveUpdateCheckState() error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	output := captureUpdateStatusOutput(t, func() {
		printPersistedUpdateStatus(&config.Config{Database: config.DatabaseConfig{Driver: "sqlite", Name: path}}, "1.2.3", now)
	})
	if !strings.Contains(output, "Update: unknown (last successful check ") {
		t.Fatalf("stale status output = %q, want unknown with last check time", output)
	}

	missingPath := filepath.Join(t.TempDir(), "missing.db")
	output = captureUpdateStatusOutput(t, func() {
		printPersistedUpdateStatus(&config.Config{Database: config.DatabaseConfig{Driver: "sqlite", Name: missingPath}}, "1.2.3", now)
	})
	if output != "Update: unknown\n" {
		t.Fatalf("missing state output = %q, want unknown", output)
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatalf("status created a missing SQLite database: %v", err)
	}
}

func TestMaintenanceTokenMasksAllButPrefixAndLastFour(t *testing.T) {
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	output := captureUpdateStatusOutput(t, func() {
		if code := runMaintenanceToken(&config.Config{Server: config.ServerConfig{OperatorToken: token}}); code != 0 {
			t.Fatalf("runMaintenanceToken() = %d, want 0", code)
		}
	})
	if !strings.Contains(output, "adm_"+strings.Repeat("•", len(token)-8)+"stuv") {
		t.Fatalf("masked token output = %q", output)
	}
	if strings.Contains(output, token) {
		t.Fatalf("masked token output disclosed the token: %q", output)
	}
	if code := runMaintenanceToken(&config.Config{}); code == 0 {
		t.Fatal("runMaintenanceToken() accepted a missing token")
	}
}

func TestMaintenanceSchedulerHistoryPrintsStoredRuns(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	databasePath := filepath.Join(t.TempDir(), "server.db")
	db, err := store.ConnectWithDBDir("sqlite", databasePath, "", "", filepath.Join(filepath.Dir(databasePath), "backups"))
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema() error = %v", err)
	}
	startedAt := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	runID, err := db.BeginSchedulerRun("backup_daily", "node-1", startedAt)
	if err != nil {
		t.Fatalf("BeginSchedulerRun() error = %v", err)
	}
	if err := db.FinishSchedulerRun(store.SchedulerRun{
		ID: runID, TaskID: "backup_daily", StartedAt: startedAt.Unix(), FinishedAt: startedAt.Add(1500 * time.Millisecond).Unix(),
		Status: "failed", Error: "disk full", DurationMS: 1500,
	}); err != nil {
		t.Fatalf("FinishSchedulerRun() error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	output := captureUpdateStatusOutput(t, func() {
		cfg := &config.Config{Database: config.DatabaseConfig{Driver: "sqlite", Name: databasePath}}
		if code := runMaintenanceSchedulerHistory(cfg, "backup_daily", "de"); code != 0 {
			t.Fatalf("runMaintenanceSchedulerHistory() = %d, want 0", code)
		}
	})
	for _, expected := range []string{"Run history for backup_daily:", "06.12.2026 13:00:00 CET", "failed", "disk full"} {
		if !strings.Contains(output, expected) {
			t.Errorf("scheduler history output %q does not contain %q", output, expected)
		}
	}
}

func captureUpdateStatusOutput(t *testing.T, call func()) string {
	t.Helper()
	previous := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe() error = %v", err)
	}
	os.Stdout = writer
	call()
	if err := writer.Close(); err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}
	os.Stdout = previous
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read captured output: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close stdout reader: %v", err)
	}
	return string(data)
}
