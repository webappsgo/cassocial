package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestListClusterNodesAPIRequiresAdminSession(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated node list status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	response = httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/node-a", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated node detail status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestListClusterNodesAPIStandaloneConflict(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.listClusterNodesAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil))
	if response.Code != http.StatusConflict {
		t.Fatalf("standalone node list status = %d, want %d", response.Code, http.StatusConflict)
	}
}

func TestGetClusterNodeAPIStandaloneConflict(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.getClusterNodeAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/node-a", nil))
	if response.Code != http.StatusConflict {
		t.Fatalf("standalone node detail status = %d, want %d", response.Code, http.StatusConflict)
	}
}

func TestValidPublicOnionAddress(t *testing.T) {
	valid := "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
	for _, address := range []string{valid, strings.ToUpper(valid)} {
		if !validPublicOnionAddress(address) {
			t.Errorf("validPublicOnionAddress(%q) = false", address)
		}
	}
	for _, address := range []string{"node.example.com", "short.onion", strings.Repeat("a", 57) + ".onion", strings.Repeat("a", 55) + "0.onion"} {
		if validPublicOnionAddress(address) {
			t.Errorf("validPublicOnionAddress(%q) = true", address)
		}
	}
}

func TestClusterNodeStatusUsesHeartbeatAge(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		name          string
		storedStatus  string
		lastHeartbeat time.Time
		want          string
	}{
		{name: "fresh stored health", storedStatus: "healthy", lastHeartbeat: now.Add(-time.Minute), want: "healthy"},
		{name: "fresh stored degradation", storedStatus: "degraded", lastHeartbeat: now.Add(-time.Minute), want: "degraded"},
		{name: "stale heartbeat", storedStatus: "healthy", lastHeartbeat: now.Add(-2 * time.Minute), want: "degraded"},
		{name: "offline heartbeat", storedStatus: "healthy", lastHeartbeat: now.Add(-6 * time.Minute), want: "offline"},
		{name: "future heartbeat", storedStatus: "healthy", lastHeartbeat: now.Add(time.Minute), want: "degraded"},
		{name: "missing heartbeat", storedStatus: "healthy", want: "offline"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := clusterNodeStatus(test.storedStatus, test.lastHeartbeat); got != test.want {
				t.Fatalf("clusterNodeStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestGetClusterNodeAPINotFound(t *testing.T) {
	router := newTestRouter(t)
	router.db.Driver = "postgres"
	_, err := router.db.Exec(`CREATE TABLE nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL,
		public_url TEXT NOT NULL, version TEXT NOT NULL, commit_hash TEXT NOT NULL,
		status TEXT NOT NULL, last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL,
		display_name TEXT NOT NULL, uptime_seconds INTEGER NOT NULL, system_info BLOB NOT NULL,
		installation_secret_version INTEGER NOT NULL, server_security_encryption_key_version INTEGER NOT NULL,
		cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL,
		learned_origins_version TIMESTAMP
	)`)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/missing", nil)
	request.SetPathValue("node", "missing")
	router.getClusterNodeAPI(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing node detail status = %d, want %d; body = %s", response.Code, http.StatusNotFound, response.Body.String())
	}
}

func TestListClusterNodesAPIOmitsPrivateAddress(t *testing.T) {
	router := newTestRouter(t)
	router.db.Driver = "postgres"
	_, err := router.db.Exec(`CREATE TABLE nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL,
		public_url TEXT NOT NULL, version TEXT NOT NULL, commit_hash TEXT NOT NULL,
		status TEXT NOT NULL, last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL,
		display_name TEXT NOT NULL, uptime_seconds INTEGER NOT NULL, system_info BLOB NOT NULL,
		installation_secret_version INTEGER NOT NULL, server_security_encryption_key_version INTEGER NOT NULL,
		cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL,
		learned_origins_version TIMESTAMP
	)`)
	if err != nil {
		t.Fatal(err)
	}
	lastHeartbeat := time.Now().UTC().Truncate(time.Second)
	joinedAt := lastHeartbeat.Add(-time.Hour)
	if _, err := router.db.ExecR(`INSERT INTO nodes (
		id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat,
		joined_at, display_name, uptime_seconds, system_info, installation_secret_version,
		server_security_encryption_key_version, cookie_signing_key_version,
		csrf_token_secret_version, learned_origins_version
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"node-a", "node-a.example.com", "10.0.0.8", "https://node-a.example.com", "1.2.3", "abc123",
		"healthy", lastHeartbeat.Format("2006-01-02 15:04:05"), joinedAt.Format("2006-01-02 15:04:05"), "Node A", 3600,
		[]byte(`{"cpu_percent":12.5,"memory_used_bytes":100,"memory_total_bytes":200,"disk_used_bytes":300,"disk_total_bytes":400,"database":{"status":"healthy","latency_ms":2.5},"tor":{"status":"enabled","onion_address":"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"}}`), 1, 1, 1, 1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := router.db.ListClusterNodeRecords(); err != nil {
		t.Fatalf("ListClusterNodeRecords(): %v", err)
	}

	response := httptest.NewRecorder()
	router.listClusterNodesAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("node list status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "10.0.0.8") || strings.Contains(response.Body.String(), "ip_address") {
		t.Fatalf("node list exposed private address data: %s", response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Nodes []clusterNodeListItem `json:"nodes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || len(result.Data.Nodes) != 1 {
		t.Fatalf("node list envelope = %#v", result)
	}
	node := result.Data.Nodes[0]
	if node.ID != "node-a" || node.DisplayName != "Node A" || node.PublicURL != "https://node-a.example.com" || node.Hostname != "node-a.example.com" || node.Version != "1.2.3" || node.CommitHash != "abc123" || node.Status != "healthy" || node.UptimeSeconds != 3600 {
		t.Fatalf("node list item = %#v", node)
	}
	if !node.LastHeartbeat.Equal(lastHeartbeat) || !node.JoinedAt.Equal(joinedAt) {
		t.Fatalf("node timestamps = %#v", node)
	}

	detailResponse := httptest.NewRecorder()
	detailRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/node-a", nil)
	detailRequest.SetPathValue("node", "node-a")
	router.getClusterNodeAPI(detailResponse, detailRequest)
	if detailResponse.Code != http.StatusOK {
		t.Fatalf("node detail status = %d, body = %s", detailResponse.Code, detailResponse.Body.String())
	}
	var detail struct {
		Data clusterNodeDetailResponse `json:"data"`
	}
	if err := json.Unmarshal(detailResponse.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Data.System.Status != "healthy" || detail.Data.System.CPUPercent == nil || *detail.Data.System.CPUPercent != 12.5 || detail.Data.Database.Status != "healthy" || detail.Data.Database.LatencyMS == nil || *detail.Data.Database.LatencyMS != 2.5 || detail.Data.Tor.Status != "enabled" || detail.Data.Tor.OnionAddress == nil {
		t.Fatalf("node detail heartbeat sections = %#v", detail.Data)
	}
	if strings.Contains(detailResponse.Body.String(), "10.0.0.8") || strings.Contains(detailResponse.Body.String(), "ip_address") {
		t.Fatalf("node detail exposed private address data: %s", detailResponse.Body.String())
	}
	if _, err := router.db.ExecR("UPDATE nodes SET last_heartbeat = ? WHERE id = ?", time.Now().UTC().Add(-2*time.Minute).Format("2006-01-02 15:04:05"), "node-a"); err != nil {
		t.Fatal(err)
	}
	staleResponse := httptest.NewRecorder()
	staleRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/node-a", nil)
	staleRequest.SetPathValue("node", "node-a")
	router.getClusterNodeAPI(staleResponse, staleRequest)
	if staleResponse.Code != http.StatusOK {
		t.Fatalf("stale node detail status = %d, body = %s", staleResponse.Code, staleResponse.Body.String())
	}
	if err := json.Unmarshal(staleResponse.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Data.Status != "degraded" || detail.Data.System.Status != "degraded" || detail.Data.System.CPUPercent != nil || detail.Data.Database.Status != "degraded" || detail.Data.Database.LatencyMS != nil || detail.Data.Tor.Status != "degraded" || detail.Data.Tor.OnionAddress != nil {
		t.Fatalf("stale node detail sections = %#v", detail.Data)
	}
}
