package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/scheduler"
	"github.com/webappsgo/cassocial/src/server/store"
)

const healthDiskMinimumFreeBytes int64 = 64 << 20

func HealthHTTPStatus(status string) int {
	switch status {
	case "unhealthy", "maintenance", "shutting_down":
		return http.StatusServiceUnavailable
	default:
		return http.StatusOK
	}
}

// HealthProbe caches the core health checks refreshed by the built-in scheduler.
type HealthProbe struct {
	mu                     sync.RWMutex
	providersMu            sync.RWMutex
	db                     *store.DB
	dataDir                string
	scheduler              *scheduler.Scheduler
	checks                 HealthChecks
	maintenance            HealthMaintenanceSnapshot
	shuttingDown           bool
	criticalDatasetFailure bool
	cacheFallback          bool
	updatedAt              time.Time
	datasetChecks          []DatasetHealthCheck
	cacheProvider          CacheHealthProvider
}

// CacheHealthProvider exposes the configured cache health and local fallback state.
type CacheHealthProvider interface {
	Health(context.Context) error
	Fallback() bool
}

// DatasetHealthCheck registers one runtime data source in stable output order.
type DatasetHealthCheck struct {
	Key      string
	Critical bool
	Probe    func() string
}

type HealthMaintenanceSnapshot struct {
	Enabled             bool
	DatabaseUnavailable bool
	Reason              string
	Message             string
	Since               string
}

func NewHealthProbe(db *store.DB, dataDir string, taskScheduler *scheduler.Scheduler) *HealthProbe {
	return &HealthProbe{
		db:        db,
		dataDir:   dataDir,
		scheduler: taskScheduler,
		checks:    HealthChecks{"database": "error", "cache": "ok", "disk": "error", "scheduler": "error"},
	}
}

// Refresh probes the database, local cache backend, data volume, and scheduler heartbeat.
func (p *HealthProbe) Refresh(ctx context.Context) {
	checks := HealthChecks{"database": "ok", "cache": "ok", "disk": "ok", "scheduler": "ok"}
	if p.db == nil || p.db.CheckHealth(ctx) != nil {
		checks["database"] = "error"
	}
	if err := probeHealthDisk(p.dataDir); err != nil {
		checks["disk"] = "error"
	}
	if !p.schedulerHealthy(time.Now().UTC()) {
		checks["scheduler"] = "error"
	}
	p.providersMu.RLock()
	datasetChecks := append([]DatasetHealthCheck(nil), p.datasetChecks...)
	cacheProvider := p.cacheProvider
	p.providersMu.RUnlock()
	cacheFallback := false
	if cacheProvider != nil {
		cacheCtx, cancel := context.WithTimeout(ctx, time.Second)
		if err := cacheProvider.Health(cacheCtx); err != nil {
			checks["cache"] = "error"
		}
		cancel()
		cacheFallback = cacheProvider.Fallback()
	}
	for _, check := range datasetChecks {
		if check.Probe == nil {
			continue
		}
		value := check.Probe()
		if value != "ok" && value != "degraded" && value != "error" {
			value = "error"
		}
		checks[check.Key] = value
	}
	criticalDatasetFailure := false
	for _, check := range datasetChecks {
		if check.Critical && checks[check.Key] == "error" {
			criticalDatasetFailure = true
			break
		}
	}
	maintenance := p.readMaintenanceSnapshot()
	p.mu.Lock()
	p.checks = checks
	p.maintenance = maintenance
	p.criticalDatasetFailure = criticalDatasetFailure
	p.cacheFallback = cacheFallback
	p.updatedAt = time.Now().UTC()
	p.mu.Unlock()
}

// SetCacheHealthProvider configures the backend checked during scheduled health refreshes.
func (p *HealthProbe) SetCacheHealthProvider(provider CacheHealthProvider) {
	if p == nil {
		return
	}
	p.providersMu.Lock()
	p.cacheProvider = provider
	p.providersMu.Unlock()
}

// CacheFallback reports whether local counters are serving instead of the external cache.
func (p *HealthProbe) CacheFallback() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cacheFallback
}

// ReplaceDatasetChecks atomically replaces the dataset registry in registration order.
func (p *HealthProbe) ReplaceDatasetChecks(checks []DatasetHealthCheck) error {
	if p == nil {
		return fmt.Errorf("health probe is unavailable")
	}
	seen := make(map[string]struct{}, len(checks))
	for _, check := range checks {
		if check.Key == "" || check.Probe == nil {
			return fmt.Errorf("dataset health check requires a key and probe")
		}
		if _, exists := seen[check.Key]; exists {
			return fmt.Errorf("duplicate dataset health check %q", check.Key)
		}
		seen[check.Key] = struct{}{}
	}
	p.providersMu.Lock()
	p.datasetChecks = append([]DatasetHealthCheck(nil), checks...)
	p.providersMu.Unlock()
	return nil
}

// CriticalDatasetFailure reports whether the latest probe found a critical dataset unusable.
func (p *HealthProbe) CriticalDatasetFailure() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.criticalDatasetFailure
}

// Snapshot returns the most recent cached core probe values and refresh time.
func (p *HealthProbe) Snapshot() (HealthChecks, time.Time) {
	if p == nil {
		return HealthChecks{"database": "error", "cache": "ok", "disk": "error", "scheduler": "error"}, time.Time{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	checks := make(HealthChecks, len(p.checks))
	for key, value := range p.checks {
		checks[key] = value
	}
	if !p.schedulerHealthy(time.Now().UTC()) {
		checks["scheduler"] = "error"
	}
	return checks, p.updatedAt
}

func (p *HealthProbe) MaintenanceSnapshot() HealthMaintenanceSnapshot {
	if p == nil {
		return HealthMaintenanceSnapshot{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.maintenance
}

func (p *HealthProbe) SetShuttingDown() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.shuttingDown = true
	p.mu.Unlock()
}

func (p *HealthProbe) ShuttingDown() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.shuttingDown
}

func (p *HealthProbe) readMaintenanceSnapshot() HealthMaintenanceSnapshot {
	state := HealthMaintenanceSnapshot{Message: "The server is temporarily unavailable during maintenance."}
	if p.db == nil {
		state.Enabled = true
		state.DatabaseUnavailable = true
		state.Reason = "database_connection"
		return state
	}
	value, err := p.db.GetSetting("maintenance_mode")
	if err != nil {
		state.Enabled = true
		state.DatabaseUnavailable = true
		state.Reason = "database_connection"
		return state
	}
	state.Enabled = value == "1" || value == "true" || value == "yes" || value == "on"
	if !state.Enabled {
		return state
	}
	state.Reason, _ = p.db.GetSetting("maintenance_reason")
	if state.Reason == "" {
		state.Reason = "maintenance"
	}
	if message, err := p.db.GetSetting("maintenance_message"); err == nil && message != "" {
		state.Message = message
	}
	state.Since, _ = p.db.GetSetting("maintenance_since")
	if _, err := time.Parse(time.RFC3339, state.Since); err != nil {
		state.Since = ""
	}
	return state
}

func (p *HealthProbe) schedulerHealthy(now time.Time) bool {
	if p.scheduler == nil {
		return true
	}
	if !p.scheduler.Running() {
		return false
	}
	interval := p.scheduler.ShortestTaskInterval()
	if interval <= 0 {
		return false
	}
	heartbeat := p.scheduler.Heartbeat()
	age := now.Sub(heartbeat)
	return !heartbeat.IsZero() && age >= 0 && age < 2*interval
}

func probeHealthDisk(dataDir string) error {
	if dataDir == "" {
		return fmt.Errorf("data directory is empty")
	}
	file, err := os.CreateTemp(dataDir, ".health-probe-")
	if err != nil {
		return fmt.Errorf("create disk probe: %w", err)
	}
	name := file.Name()
	if _, err := file.Write([]byte("ok")); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return fmt.Errorf("write disk probe: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close disk probe: %w", err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("remove disk probe: %w", err)
	}
	free, err := diskAvailableBytes(filepath.Clean(dataDir))
	if err != nil {
		return err
	}
	if free < healthDiskMinimumFreeBytes {
		return fmt.Errorf("data volume has less than 64 MiB free")
	}
	return nil
}
