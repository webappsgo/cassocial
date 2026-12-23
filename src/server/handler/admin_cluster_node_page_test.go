package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdminClusterNodePageShowsStandaloneStateWithoutJavaScript(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/node-a", nil)
	request.SetPathValue("node", "node-a")
	router.serveAdminClusterNodePage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("cluster node page status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "Cluster node details are available") || !strings.Contains(response.Body.String(), "/server/administration/nodes") {
		t.Fatalf("cluster node page is missing standalone guidance or back link: %s", response.Body.String())
	}
}

func TestAdminClusterNodePageRouteRequiresAdminSession(t *testing.T) {
	router := newTestRouter(t)
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/nodes/node-a", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated cluster node page status/location = %d/%q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminClusterNodePageUsesNotFoundForUnknownNode(t *testing.T) {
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
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/missing", nil)
	request.SetPathValue("node", "missing")
	router.serveAdminClusterNodePage(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown node page status = %d, want %d", response.Code, http.StatusNotFound)
	}
}

func TestAdminClusterNodePageRendersHeartbeatFields(t *testing.T) {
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
	_, err = router.db.ExecR(`INSERT INTO nodes (
		id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat,
		joined_at, display_name, uptime_seconds, system_info, installation_secret_version,
		server_security_encryption_key_version, cookie_signing_key_version,
		csrf_token_secret_version, learned_origins_version
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"node-a", "node-a.example.com", "10.0.0.8", "https://node-a.example.com", "1.2.3", "abc123",
		"healthy", lastHeartbeat.Format("2006-01-02 15:04:05"), lastHeartbeat.Add(-time.Hour).Format("2006-01-02 15:04:05"), "Node A", 3600,
		[]byte(`{"cpu_percent":12.5,"memory_used_bytes":100,"memory_total_bytes":200,"disk_used_bytes":300,"disk_total_bytes":400,"database":{"status":"healthy","latency_ms":2.5},"tor":{"status":"enabled","onion_address":"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"}}`), 1, 1, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/node-a", nil)
	request.SetPathValue("node", "node-a")
	router.serveAdminClusterNodePage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("cluster node page status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{"Node A", "node-a.example.com", "1.2.3", "3600", "12.5%", "100 / 200", "300 / 400", "2.5 ms", "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"} {
		if !strings.Contains(body, expected) {
			t.Errorf("cluster node page is missing %q", expected)
		}
	}
	if strings.Contains(body, "10.0.0.8") {
		t.Fatal("cluster node page exposed a private address")
	}
}
