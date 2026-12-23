package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type clusterNodeListItem struct {
	ID            string    `json:"id"`
	DisplayName   string    `json:"display_name"`
	PublicURL     string    `json:"public_url"`
	Hostname      string    `json:"hostname"`
	Version       string    `json:"version"`
	CommitHash    string    `json:"commit_hash"`
	Status        string    `json:"status"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	JoinedAt      time.Time `json:"joined_at"`
	UptimeSeconds int64     `json:"uptime_seconds"`
}

type clusterNodeListResponse struct {
	Nodes []clusterNodeListItem `json:"nodes"`
}

type clusterNodeDetailResponse struct {
	ID            string                   `json:"id"`
	DisplayName   string                   `json:"display_name"`
	Hostname      string                   `json:"hostname"`
	PublicURL     string                   `json:"public_url"`
	Version       string                   `json:"version"`
	CommitHash    string                   `json:"commit_hash"`
	Status        string                   `json:"status"`
	LastHeartbeat time.Time                `json:"last_heartbeat"`
	JoinedAt      time.Time                `json:"joined_at"`
	UptimeSeconds int64                    `json:"uptime_seconds"`
	System        clusterNodeSystemSummary `json:"system"`
	Database      clusterNodeDBSummary     `json:"database"`
	Tor           clusterNodeTorSummary    `json:"tor"`
}

type clusterNodeSystemSummary struct {
	Status           string   `json:"status"`
	CPUPercent       *float64 `json:"cpu_percent"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	DiskUsedBytes    *uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   *uint64  `json:"disk_total_bytes"`
}

type clusterNodeDBSummary struct {
	Status    string   `json:"status"`
	LatencyMS *float64 `json:"latency_ms"`
}

type clusterNodeTorSummary struct {
	Status       string  `json:"status"`
	OnionAddress *string `json:"onion_address"`
}

type clusterNodeHeartbeatInfo struct {
	CPUPercent       *float64 `json:"cpu_percent"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	DiskUsedBytes    *uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   *uint64  `json:"disk_total_bytes"`
	Database         struct {
		Status    string   `json:"status"`
		LatencyMS *float64 `json:"latency_ms"`
	} `json:"database"`
	Tor struct {
		Status       string `json:"status"`
		OnionAddress string `json:"onion_address"`
	} `json:"tor"`
}

func (rt *Router) listClusterNodesAPI(w http.ResponseWriter, _ *http.Request) {
	if strings.EqualFold(rt.db.Driver, "sqlite") || strings.EqualFold(rt.db.Driver, "libsql") {
		respondAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "cluster node registry is unavailable in standalone mode")
		return
	}

	records, err := rt.db.ListClusterNodeRecords()
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not load cluster nodes")
		return
	}

	nodes := make([]clusterNodeListItem, 0, len(records))
	for _, node := range records {
		nodes = append(nodes, clusterNodeListItem{
			ID: node.ID, DisplayName: node.DisplayName, PublicURL: node.PublicURL,
			Hostname: node.Hostname, Version: node.Version, CommitHash: node.CommitHash,
			Status: clusterNodeStatus(node.Status, node.LastHeartbeat), LastHeartbeat: node.LastHeartbeat.UTC(),
			JoinedAt: node.JoinedAt.UTC(), UptimeSeconds: node.UptimeSeconds,
		})
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": clusterNodeListResponse{Nodes: nodes}})
}

func (rt *Router) getClusterNodeAPI(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(rt.db.Driver, "sqlite") || strings.EqualFold(rt.db.Driver, "libsql") {
		respondAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "cluster node registry is unavailable in standalone mode")
		return
	}
	node, err := rt.db.GetClusterNodeRecord(r.PathValue("node"))
	if errors.Is(err, sql.ErrNoRows) {
		respondAPIError(w, http.StatusNotFound, "NOT_FOUND", "cluster node not found")
		return
	}
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not load cluster node")
		return
	}
	var heartbeat clusterNodeHeartbeatInfo
	validHeartbeat := json.Unmarshal(node.SystemInfo, &heartbeat) == nil && json.Valid(node.SystemInfo)
	heartbeatAge := time.Since(node.LastHeartbeat)
	staleHeartbeat := node.LastHeartbeat.IsZero() || heartbeatAge < 0 || heartbeatAge >= 90*time.Second
	if !validHeartbeat {
		heartbeat = clusterNodeHeartbeatInfo{}
	}
	if heartbeat.CPUPercent != nil && (*heartbeat.CPUPercent < 0 || *heartbeat.CPUPercent > 100) {
		heartbeat.CPUPercent = nil
	}
	if heartbeat.MemoryUsedBytes != nil && heartbeat.MemoryTotalBytes != nil && *heartbeat.MemoryUsedBytes > *heartbeat.MemoryTotalBytes {
		heartbeat.MemoryUsedBytes = nil
		heartbeat.MemoryTotalBytes = nil
	}
	if heartbeat.DiskUsedBytes != nil && heartbeat.DiskTotalBytes != nil && *heartbeat.DiskUsedBytes > *heartbeat.DiskTotalBytes {
		heartbeat.DiskUsedBytes = nil
		heartbeat.DiskTotalBytes = nil
	}
	if heartbeat.Database.LatencyMS != nil && *heartbeat.Database.LatencyMS < 0 {
		heartbeat.Database.LatencyMS = nil
	}
	systemStatus := "healthy"
	if !validHeartbeat || staleHeartbeat || heartbeat.CPUPercent == nil || heartbeat.MemoryUsedBytes == nil || heartbeat.MemoryTotalBytes == nil || heartbeat.DiskUsedBytes == nil || heartbeat.DiskTotalBytes == nil {
		systemStatus = "degraded"
	}
	databaseStatus := heartbeat.Database.Status
	if !validHeartbeat || staleHeartbeat || (databaseStatus != "healthy" && databaseStatus != "degraded" && databaseStatus != "unavailable") {
		databaseStatus = "degraded"
	}
	torStatus := heartbeat.Tor.Status
	if !validHeartbeat || staleHeartbeat || (torStatus != "enabled" && torStatus != "disabled" && torStatus != "unavailable") {
		torStatus = "degraded"
	}
	var onionAddress *string
	if torStatus == "enabled" && validPublicOnionAddress(heartbeat.Tor.OnionAddress) && !staleHeartbeat {
		address := strings.ToLower(strings.TrimSpace(heartbeat.Tor.OnionAddress))
		onionAddress = &address
	} else if torStatus == "enabled" {
		torStatus = "degraded"
	}
	if staleHeartbeat {
		heartbeat.CPUPercent = nil
		heartbeat.MemoryUsedBytes = nil
		heartbeat.MemoryTotalBytes = nil
		heartbeat.DiskUsedBytes = nil
		heartbeat.DiskTotalBytes = nil
		heartbeat.Database.LatencyMS = nil
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": clusterNodeDetailResponse{
			ID: node.ID, DisplayName: node.DisplayName, Hostname: node.Hostname,
			PublicURL: node.PublicURL, Version: node.Version,
			CommitHash: node.CommitHash, Status: clusterNodeStatus(node.Status, node.LastHeartbeat),
			LastHeartbeat: node.LastHeartbeat.UTC(), JoinedAt: node.JoinedAt.UTC(),
			UptimeSeconds: node.UptimeSeconds,
			System: clusterNodeSystemSummary{
				Status: systemStatus, CPUPercent: heartbeat.CPUPercent,
				MemoryUsedBytes: heartbeat.MemoryUsedBytes, MemoryTotalBytes: heartbeat.MemoryTotalBytes,
				DiskUsedBytes: heartbeat.DiskUsedBytes, DiskTotalBytes: heartbeat.DiskTotalBytes,
			},
			Database: clusterNodeDBSummary{Status: databaseStatus, LatencyMS: heartbeat.Database.LatencyMS},
			Tor:      clusterNodeTorSummary{Status: torStatus, OnionAddress: onionAddress},
		},
	})
}

func clusterNodeStatus(storedStatus string, lastHeartbeat time.Time) string {
	if lastHeartbeat.IsZero() {
		return "offline"
	}
	age := time.Since(lastHeartbeat)
	if age < 0 {
		return "degraded"
	}
	if age >= 5*time.Minute {
		return "offline"
	}
	if age >= 90*time.Second {
		return "degraded"
	}
	switch storedStatus {
	case "healthy", "degraded", "offline":
		return storedStatus
	default:
		return "degraded"
	}
}

func validPublicOnionAddress(address string) bool {
	address = strings.ToLower(strings.TrimSpace(address))
	if !strings.HasSuffix(address, ".onion") {
		return false
	}
	label := strings.TrimSuffix(address, ".onion")
	if len(label) != 56 {
		return false
	}
	for _, character := range label {
		if character < 'a' || character > 'z' {
			if character < '2' || character > '7' {
				return false
			}
		}
	}
	return true
}
