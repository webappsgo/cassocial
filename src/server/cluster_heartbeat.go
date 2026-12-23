package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime"
	runtimemetrics "runtime/metrics"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

var ErrClusterHeartbeatNodeRemoved = errors.New("cluster node was removed from the shared registry")

// ClusterHeartbeatSystemInfo contains the local resource values recorded with a
// heartbeat. Unsupported measurements remain null so readers can show them as unavailable.
type ClusterHeartbeatSystemInfo struct {
	CPUPercent       *float64 `json:"cpu_percent"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	DiskUsedBytes    *uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   *uint64  `json:"disk_total_bytes"`
}

type ClusterSystemCollector struct {
	mu          sync.Mutex
	dataDir     string
	lastAt      time.Time
	lastCPUTime float64
	lastCPUOK   bool
}

func NewClusterSystemCollector(dataDir string) *ClusterSystemCollector {
	collector := &ClusterSystemCollector{dataDir: dataDir}
	collector.lastAt = time.Now()
	collector.lastCPUTime, collector.lastCPUOK = clusterCPUSeconds()
	return collector
}

func (collector *ClusterSystemCollector) Collect(ctx context.Context) (ClusterHeartbeatSystemInfo, error) {
	if err := ctx.Err(); err != nil {
		return ClusterHeartbeatSystemInfo{}, err
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	used, total, diskErr := diskUsageBytes(collector.dataDir)
	now := time.Now()
	cpuTime, cpuOK := clusterCPUSeconds()
	var cpuPercent *float64
	collector.mu.Lock()
	if cpuOK && collector.lastCPUOK && now.After(collector.lastAt) {
		elapsed := now.Sub(collector.lastAt).Seconds()
		percent := (cpuTime - collector.lastCPUTime) / (elapsed * float64(runtime.GOMAXPROCS(0))) * 100
		if percent >= 0 && !math.IsNaN(percent) && !math.IsInf(percent, 0) {
			if percent > 100 {
				percent = 100
			}
			cpuPercent = &percent
		}
	}
	collector.lastAt, collector.lastCPUTime, collector.lastCPUOK = now, cpuTime, cpuOK
	collector.mu.Unlock()
	usedMemory, totalMemory := uint64(memory.Alloc), uint64(memory.Sys)
	info := ClusterHeartbeatSystemInfo{
		CPUPercent: cpuPercent, MemoryUsedBytes: &usedMemory, MemoryTotalBytes: &totalMemory,
	}
	if diskErr == nil {
		usedDisk, totalDisk := used, total
		info.DiskUsedBytes, info.DiskTotalBytes = &usedDisk, &totalDisk
	}
	return info, nil
}

func clusterCPUSeconds() (float64, bool) {
	sample := []runtimemetrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	runtimemetrics.Read(sample)
	if sample[0].Value.Kind() != runtimemetrics.KindFloat64 {
		return 0, false
	}
	return sample[0].Value.Float64(), true
}

type clusterHeartbeatSystemDocument struct {
	ClusterHeartbeatSystemInfo
	Database struct {
		Status    string   `json:"status"`
		LatencyMS *float64 `json:"latency_ms"`
	} `json:"database"`
	Tor struct {
		Status       string `json:"status"`
		OnionAddress string `json:"onion_address"`
	} `json:"tor"`
}

// ClusterHeartbeatCollector gathers server-owned metadata and publishes the
// node's latest local health snapshot into its shared registry row.
type ClusterHeartbeatCollector struct {
	DB                *store.DB
	Config            *config.Config
	Version           string
	CommitHash        string
	StartedAt         time.Time
	Health            func() HealthChecks
	CollectSystemInfo func(context.Context) (ClusterHeartbeatSystemInfo, error)
	Tor               func() TorHealthFeature
	Now               func() time.Time
	DatabasePing      func() error
}

// Publish builds the latest heartbeat, writes it to the shared registry, and
// reports removal when the registry update affects no row.
func (collector *ClusterHeartbeatCollector) Publish(ctx context.Context) error {
	if collector == nil || collector.DB == nil {
		return errors.New("cluster heartbeat database is unavailable")
	}
	heartbeat, err := collector.Collect(ctx)
	if err != nil {
		return err
	}
	updated, err := collector.DB.UpdateClusterNodeHeartbeat(heartbeat)
	if err != nil {
		return err
	}
	if !updated {
		return fmt.Errorf("%w: %s", ErrClusterHeartbeatNodeRemoved, heartbeat.ID)
	}
	return nil
}

// Collect assembles values from local providers without writing to the database.
func (collector *ClusterHeartbeatCollector) Collect(ctx context.Context) (store.ClusterNodeHeartbeat, error) {
	if collector == nil || collector.DB == nil || collector.Config == nil {
		return store.ClusterNodeHeartbeat{}, errors.New("cluster heartbeat dependencies are incomplete")
	}
	if err := ctx.Err(); err != nil {
		return store.ClusterNodeHeartbeat{}, err
	}
	nodeID := strings.TrimSpace(collector.Config.Cluster.NodeID)
	if nodeID == "" {
		return store.ClusterNodeHeartbeat{}, errors.New("cluster node ID is unavailable")
	}
	if collector.CollectSystemInfo == nil || collector.Health == nil || collector.Tor == nil {
		return store.ClusterNodeHeartbeat{}, errors.New("cluster heartbeat health providers are incomplete")
	}
	now := time.Now().UTC()
	if collector.Now != nil {
		now = collector.Now().UTC()
	}
	if collector.StartedAt.IsZero() || now.Before(collector.StartedAt) {
		return store.ClusterNodeHeartbeat{}, errors.New("cluster heartbeat start time is invalid")
	}

	system, err := collector.CollectSystemInfo(ctx)
	if err != nil {
		return store.ClusterNodeHeartbeat{}, fmt.Errorf("collect cluster node system information: %w", err)
	}
	checks := collector.Health()
	databaseStatus := "healthy"
	var latencyMS *float64
	ping := collector.DatabasePing
	if ping == nil {
		ping = collector.DB.Ping
	}
	started := time.Now()
	if err := ping(); err == nil {
		latency := float64(time.Since(started).Microseconds()) / 1000
		latencyMS = &latency
	} else {
		databaseStatus = "unavailable"
	}
	status := "healthy"
	for _, check := range checks {
		if check != "ok" {
			status = "degraded"
			break
		}
	}
	if databaseStatus != "healthy" {
		status = "degraded"
	}

	torFeature := collector.Tor()
	torStatus := "disabled"
	if torFeature.Enabled {
		torStatus = "unavailable"
		if torFeature.Status == "healthy" && strings.TrimSpace(torFeature.Hostname) != "" {
			torStatus = "enabled"
		}
	}
	var document clusterHeartbeatSystemDocument
	document.ClusterHeartbeatSystemInfo = system
	document.Database.Status = databaseStatus
	document.Database.LatencyMS = latencyMS
	document.Tor.Status = torStatus
	if torStatus == "enabled" {
		document.Tor.OnionAddress = strings.TrimSpace(torFeature.Hostname)
	}
	systemInfo, err := json.Marshal(document)
	if err != nil {
		return store.ClusterNodeHeartbeat{}, fmt.Errorf("encode cluster heartbeat system information: %w", err)
	}
	installationVersion, err := clusterAppSecretVersion(collector.DB, "installation_secret")
	if err != nil {
		return store.ClusterNodeHeartbeat{}, fmt.Errorf("read installation secret version: %w", err)
	}
	cookieVersion, err := clusterAppSecretVersion(collector.DB, "cookie_signing_key")
	if err != nil {
		return store.ClusterNodeHeartbeat{}, fmt.Errorf("read cookie signing key version: %w", err)
	}
	csrfVersion, err := clusterAppSecretVersion(collector.DB, "csrf_token_secret")
	if err != nil {
		return store.ClusterNodeHeartbeat{}, fmt.Errorf("read CSRF token secret version: %w", err)
	}
	learnedOriginsVersion, err := collector.latestLearnedOriginsVersion()
	if err != nil {
		return store.ClusterNodeHeartbeat{}, err
	}
	commitHash := collector.CommitHash
	if commitHash == "" {
		commitHash = BuildCommitID
	}
	return store.ClusterNodeHeartbeat{
		ID: nodeID, Version: collector.Version, CommitHash: commitHash, Status: status,
		LastHeartbeat: now, UptimeSeconds: int64(now.Sub(collector.StartedAt).Seconds()),
		SystemInfo: systemInfo, InstallationSecretVersion: installationVersion,
		ServerSecurityEncryptionKeyVersion: int64(collector.Config.Server.Security.EncryptionKeyVersion),
		CookieSigningKeyVersion:            cookieVersion, CSRFTokenSecretVersion: csrfVersion,
		LearnedOriginsVersion: learnedOriginsVersion,
	}, nil
}

func clusterAppSecretVersion(db *store.DB, name string) (int64, error) {
	version, err := db.GetAppSecretVersion(name)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return version, err
}

func (collector *ClusterHeartbeatCollector) latestLearnedOriginsVersion() (*time.Time, error) {
	table := "srv_learned_origins"
	if strings.EqualFold(collector.DB.Driver, "sqlite") || strings.EqualFold(collector.DB.Driver, "libsql") {
		table = "learned_origins"
	}
	var observedAt sql.NullInt64
	query := fmt.Sprintf("SELECT MAX(observed_at) FROM %s", table)
	if err := collector.DB.QueryRowR(query).Scan(&observedAt); err != nil {
		return nil, fmt.Errorf("read latest learned-origin timestamp: %w", err)
	}
	if !observedAt.Valid || observedAt.Int64 <= 0 {
		return nil, nil
	}
	version := time.Unix(observedAt.Int64, 0).UTC()
	return &version, nil
}
