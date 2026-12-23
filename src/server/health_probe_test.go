package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/scheduler"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestHealthProbeCachesCoreChecksUntilRefresh(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	probe := NewHealthProbe(db, t.TempDir(), nil)
	probe.Refresh(context.Background())
	checks, refreshed := probe.Snapshot()
	if checks["database"] != "ok" || checks["disk"] != "ok" || checks["cache"] != "ok" || checks["scheduler"] != "ok" || refreshed.IsZero() {
		t.Fatalf("initial health snapshot = %#v at %v", checks, refreshed)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	checks, unchanged := probe.Snapshot()
	if checks["database"] != "ok" || !unchanged.Equal(refreshed) {
		t.Fatalf("snapshot performed a live probe: %#v at %v, want cached time %v", checks, unchanged, refreshed)
	}
	probe.Refresh(context.Background())
	checks, refreshed = probe.Snapshot()
	if checks["database"] != "error" || !refreshed.After(unchanged) {
		t.Fatalf("refresh did not publish failed database result: %#v at %v", checks, refreshed)
	}
}

func TestHealthProbeCachesRegisteredDatasetChecks(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	probe := NewHealthProbe(db, t.TempDir(), nil)
	datasetStatus := "ok"
	if err := probe.ReplaceDatasetChecks([]DatasetHealthCheck{{Key: "geoip_country", Probe: func() string { return datasetStatus }}}); err != nil {
		t.Fatalf("register dataset check: %v", err)
	}
	probe.Refresh(context.Background())
	datasetStatus = "degraded"
	checks, _ := probe.Snapshot()
	if checks["geoip_country"] != "ok" {
		t.Fatalf("dataset status changed without refresh: %q", checks["geoip_country"])
	}
	probe.Refresh(context.Background())
	checks, _ = probe.Snapshot()
	if checks["geoip_country"] != "degraded" {
		t.Fatalf("dataset refresh status = %q, want degraded", checks["geoip_country"])
	}
}

func TestHealthProbeTracksCriticalDatasetFailures(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	probe := NewHealthProbe(db, t.TempDir(), nil)
	status := "error"
	if err := probe.ReplaceDatasetChecks([]DatasetHealthCheck{{Key: "required_rules", Critical: true, Probe: func() string { return status }}}); err != nil {
		t.Fatalf("register critical dataset check: %v", err)
	}
	probe.Refresh(context.Background())
	if !probe.CriticalDatasetFailure() {
		t.Fatal("critical dataset error was not reported")
	}
	status = "degraded"
	probe.Refresh(context.Background())
	if probe.CriticalDatasetFailure() {
		t.Fatal("degraded critical dataset was reported as a critical failure")
	}
}

func TestHealthProbeUsesSchedulerHeartbeat(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	taskScheduler := scheduler.New()
	if err := taskScheduler.RegisterTask("health-heartbeat", "@every 30s", func() error { return nil }); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}
	probe := NewHealthProbe(db, t.TempDir(), taskScheduler)
	probe.Refresh(context.Background())
	checks, _ := probe.Snapshot()
	if checks["scheduler"] != "error" {
		t.Fatalf("stopped scheduler health = %q, want error", checks["scheduler"])
	}

	taskScheduler.Start()
	t.Cleanup(taskScheduler.Stop)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && taskScheduler.Heartbeat().IsZero() {
		time.Sleep(time.Millisecond)
	}
	probe.Refresh(context.Background())
	checks, _ = probe.Snapshot()
	if checks["scheduler"] != "ok" {
		t.Fatalf("running scheduler health = %q, want ok", checks["scheduler"])
	}
	if probe.schedulerHealthy(taskScheduler.Heartbeat().Add(61 * time.Second)) {
		t.Fatal("scheduler health stayed valid beyond twice the shortest task interval")
	}
	if probe.schedulerHealthy(taskScheduler.Heartbeat().Add(60 * time.Second)) {
		t.Fatal("scheduler health stayed valid at twice the shortest task interval")
	}
	taskScheduler.Stop()
	checks, _ = probe.Snapshot()
	if checks["scheduler"] != "error" {
		t.Fatalf("stopped scheduler health = %q, want error", checks["scheduler"])
	}
}

func TestHealthHTTPStatus(t *testing.T) {
	for status, want := range map[string]int{
		"healthy":          200,
		"degraded":         200,
		"restart_required": 200,
		"unhealthy":        503,
		"maintenance":      503,
		"shutting_down":    503,
	} {
		if got := HealthHTTPStatus(status); got != want {
			t.Errorf("HealthHTTPStatus(%q) = %d, want %d", status, got, want)
		}
	}
}

func TestHealthProbePreservesShutdownStateAcrossRefresh(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	probe := NewHealthProbe(db, t.TempDir(), nil)
	probe.SetShuttingDown()
	probe.Refresh(context.Background())
	if !probe.ShuttingDown() {
		t.Fatal("health refresh cleared shutdown state")
	}
}

type testCacheHealthProvider struct {
	err      error
	fallback bool
}

func (provider testCacheHealthProvider) Health(context.Context) error { return provider.err }
func (provider testCacheHealthProvider) Fallback() bool               { return provider.fallback }

func TestHealthProbeReportsCacheFallbackState(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	probe := NewHealthProbe(db, t.TempDir(), nil)
	probe.SetCacheHealthProvider(testCacheHealthProvider{err: errors.New("cache unavailable"), fallback: true})
	probe.Refresh(context.Background())
	checks, _ := probe.Snapshot()
	if checks["cache"] != "error" || !probe.CacheFallback() {
		t.Fatalf("cache health = %q, fallback = %t; want error and true", checks["cache"], probe.CacheFallback())
	}
	probe.SetCacheHealthProvider(testCacheHealthProvider{})
	probe.Refresh(context.Background())
	checks, _ = probe.Snapshot()
	if checks["cache"] != "ok" || probe.CacheFallback() {
		t.Fatalf("recovered cache health = %q, fallback = %t; want ok and false", checks["cache"], probe.CacheFallback())
	}
}
