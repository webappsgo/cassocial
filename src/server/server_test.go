package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/scheduler"
	"github.com/webappsgo/cassocial/src/server/store"
)

type torServiceCapture struct {
	service *TorService
}

func (*torServiceCapture) ServeHTTP(http.ResponseWriter, *http.Request) {}

func (capture *torServiceCapture) SetTorService(service *TorService) {
	capture.service = service
}

func TestNewWiresTorServiceIntoHandler(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	handler := &torServiceCapture{}
	app, err := New(&config.Config{DataDir: t.TempDir(), Server: config.ServerConfig{Mode: "production"}}, db, handler, "test")
	if err != nil {
		t.Fatal(err)
	}
	if handler.service == nil || handler.service != app.TorService() {
		t.Fatal("server did not attach its Tor service to the HTTP handler")
	}
}

// newTestServer creates a minimal Server for testing handlers.
func newTestServer(t *testing.T) *Server {
	t.Helper()
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	cfg := &config.Config{
		DataDir: t.TempDir(),
		Server: config.ServerConfig{
			Mode: "production",
		},
	}

	s := &Server{
		config:    cfg,
		db:        db,
		startTime: time.Now(),
	}
	s.healthProbe = NewHealthProbe(db, cfg.DataDir, nil)
	s.healthProbe.Refresh(context.Background())
	return s
}

func TestConfigureSchedulerPersistenceUsesClusterNodeID(t *testing.T) {
	for _, test := range []struct {
		name    string
		nodeID  string
		wantErr bool
	}{
		{name: "configured node identity", nodeID: "saved-node-id"},
		{name: "missing node identity", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newTestServer(t)
			server.scheduler = scheduler.New()
			server.config.Cluster.NodeID = test.nodeID
			err := server.configureSchedulerPersistence()
			if (err != nil) != test.wantErr {
				t.Fatalf("configureSchedulerPersistence() error = %v, wantErr %t", err, test.wantErr)
			}
			if test.wantErr && !strings.Contains(err.Error(), "cluster.node_id") {
				t.Fatalf("missing-node error = %v, want cluster.node_id context", err)
			}
		})
	}
}

func TestConfiguredLimitDuration(t *testing.T) {
	for _, test := range []struct {
		value    string
		fallback time.Duration
		want     time.Duration
	}{
		{value: "45s", fallback: 30 * time.Second, want: 45 * time.Second},
		{value: "", fallback: 30 * time.Second, want: 30 * time.Second},
		{value: "0s", fallback: 120 * time.Second, want: 120 * time.Second},
		{value: "invalid", fallback: 120 * time.Second, want: 120 * time.Second},
	} {
		if got := configuredLimitDuration(test.value, test.fallback); got != test.want {
			t.Errorf("configuredLimitDuration(%q) = %s, want %s", test.value, got, test.want)
		}
	}
}

type runtimeLimitRecorder struct {
	limits config.LimitConfig
}

func (recorder *runtimeLimitRecorder) SetRuntimeLimits(limits config.LimitConfig) {
	recorder.limits = limits.Clone()
}

func TestServerApplyRuntimeLimitsPublishesIndependentSnapshot(t *testing.T) {
	active := 12
	recorder := &runtimeLimitRecorder{}
	app := &Server{runtimeLimitApplier: recorder}
	limits := config.LimitConfig{MaxBodySize: "2MB", MaxActiveRequests: &active}
	app.ApplyRuntimeLimits(limits)
	active = 99
	limits.MaxBodySize = "9MB"
	if recorder.limits.BodySizeBytes() != 2*1024*1024 || recorder.limits.ActiveRequestsLimit() != 12 {
		t.Fatalf("published runtime limits = %+v, want independent 2MB and 12-request snapshot", recorder.limits)
	}
	current := app.runtimeLimits.Load()
	if current == nil || current.BodySizeBytes() != 2*1024*1024 || current.ActiveRequestsLimit() != 12 {
		t.Fatalf("server runtime limits = %+v, want independent 2MB and 12-request snapshot", current)
	}
}

func TestHandleHealthz_OK(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest("GET", "/healthz", nil)
	rr := httptest.NewRecorder()
	s.handleHealthz(rr, req)

	if rr.Code != 200 {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
}

func TestRequestRestartRequiresSupervisorAndQueuesOnce(t *testing.T) {
	s := newTestServer(t)
	s.SetAutoInstallPolicy(true, true)
	if err := s.RequestRestart(); err != ErrNoSupervisor {
		t.Fatalf("RequestRestart without supervisor = %v, want %v", err, ErrNoSupervisor)
	}
	s.SetRestartSupported(true)
	s.restartRequests = make(chan struct{}, 1)
	if err := s.RequestRestart(); err != nil {
		t.Fatalf("RequestRestart with supervisor: %v", err)
	}
	if err := s.RequestRestart(); err == nil {
		t.Fatal("second restart request succeeded while one was pending")
	}
}

func TestHandleHealthz_ShuttingDown(t *testing.T) {
	s := newTestServer(t)
	s.isShuttingDown = true

	req := httptest.NewRequest("GET", "/healthz", nil)
	rr := httptest.NewRecorder()
	s.handleHealthz(rr, req)

	if rr.Code != 503 {
		t.Errorf("status = %d, want 503 when shutting down", rr.Code)
	}
}

func TestHandleAPIHealthz_OK(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest("GET", "/api/v1/healthz", nil)
	rr := httptest.NewRecorder()
	s.handleAPIHealthz(rr, req)

	if rr.Code != 200 {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	var health HealthResponse
	if err := json.NewDecoder(rr.Body).Decode(&health); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if health.Status != "healthy" {
		t.Errorf("Status = %q, want healthy", health.Status)
	}
}

func TestHandleAPIHealthz_ShuttingDown(t *testing.T) {
	s := newTestServer(t)
	s.isShuttingDown = true

	req := httptest.NewRequest("GET", "/api/v1/healthz", nil)
	rr := httptest.NewRecorder()
	s.handleAPIHealthz(rr, req)

	if rr.Code != 503 {
		t.Errorf("status = %d, want 503 when shutting down", rr.Code)
	}

	var health HealthResponse
	if err := json.NewDecoder(rr.Body).Decode(&health); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if health.Status == "healthy" {
		t.Error("status should not be healthy when shutting down")
	}
}

func TestGetHealthStatus(t *testing.T) {
	s := newTestServer(t)
	health := s.getHealthStatus()

	if health.Status == "" {
		t.Error("Status is empty")
	}
	if health.Timestamp == "" {
		t.Error("Timestamp is empty")
	}
	if health.Uptime == "" {
		t.Error("Uptime is empty")
	}
	if _, ok := health.Checks["database"]; !ok {
		t.Error("Checks missing 'database' key")
	}
	if _, ok := health.Checks["disk"]; !ok {
		t.Error("Checks missing 'disk' key")
	}
}

func TestGetHealthStatusDatasetFailureIsDegraded(t *testing.T) {
	s := newTestServer(t)
	if err := s.healthProbe.ReplaceDatasetChecks([]DatasetHealthCheck{{Key: "geoip_country", Probe: func() string { return "error" }}}); err != nil {
		t.Fatalf("register dataset check: %v", err)
	}
	s.healthProbe.Refresh(context.Background())
	health := s.getHealthStatus()
	if health.Status != "degraded" || health.Checks["geoip_country"] != "error" {
		t.Fatalf("dataset failure health = %q / %q, want degraded / error", health.Status, health.Checks["geoip_country"])
	}
}

func TestFormatUptime_Minutes(t *testing.T) {
	d := 45 * time.Minute
	got := formatUptime(d)
	if got != "45m" {
		t.Errorf("formatUptime(%v) = %q, want 45m", d, got)
	}
}

func TestFormatUptime_Hours(t *testing.T) {
	d := 2*time.Hour + 30*time.Minute
	got := formatUptime(d)
	if got != "2h 30m" {
		t.Errorf("formatUptime(%v) = %q, want '2h 30m'", d, got)
	}
}

func TestFormatUptime_Days(t *testing.T) {
	d := 3*24*time.Hour + 5*time.Hour + 15*time.Minute
	got := formatUptime(d)
	if got != "3d 5h 15m" {
		t.Errorf("formatUptime(%v) = %q, want '3d 5h 15m'", d, got)
	}
}

func TestFormatUptime_Zero(t *testing.T) {
	got := formatUptime(0)
	if got != "0s" {
		t.Errorf("formatUptime(0) = %q, want 0s", got)
	}
}

func TestIsDiskHealthy_ValidDir(t *testing.T) {
	dir := t.TempDir()
	if !isDiskHealthy(dir) {
		t.Error("isDiskHealthy returned false for writable temp dir")
	}
}

func TestIsDiskHealthy_InvalidDir(t *testing.T) {
	// Non-existent directory should return false
	if isDiskHealthy("/nonexistent/path/that/does/not/exist") {
		t.Error("isDiskHealthy returned true for non-existent dir")
	}
}

func TestGetVersion(t *testing.T) {
	s := newTestServer(t)
	s.version = "1.2.3"
	if v := s.getVersion(); v != "1.2.3" {
		t.Errorf("getVersion() = %q, want 1.2.3", v)
	}
}

func TestGetVersion_DefaultsToDev(t *testing.T) {
	s := newTestServer(t)
	s.version = ""
	if v := s.getVersion(); v != "dev" {
		t.Errorf("getVersion() = %q, want dev", v)
	}
}

func TestNew(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	cfg := &config.Config{
		DataDir: t.TempDir(),
		Limit: config.LimitConfig{
			ReadTimeout: "45s", WriteTimeout: "40s", IdleTimeout: "90s",
		},
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			Mode:    "production",
		},
	}

	s, err := New(cfg, db, nil, "1.2.3-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s == nil {
		t.Fatal("New returned nil server")
	}
	if s.config != cfg {
		t.Error("server config not set")
	}
	if s.db != db {
		t.Error("server db not set")
	}
	if s.httpServer == nil {
		t.Error("httpServer not initialized")
	} else if s.httpServer.ReadTimeout != 45*time.Second || s.httpServer.WriteTimeout != 40*time.Second || s.httpServer.IdleTimeout != 90*time.Second {
		t.Errorf("HTTP timeouts = %s/%s/%s, want 45s/40s/90s", s.httpServer.ReadTimeout, s.httpServer.WriteTimeout, s.httpServer.IdleTimeout)
	}
}

func TestRemovedClusterNodeBlocksRequests(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	called := false
	cfg := &config.Config{
		ConfigDir: t.TempDir(), DataDir: t.TempDir(), LogDir: t.TempDir(),
		Server: config.ServerConfig{I18N: config.I18NConfig{DefaultLanguage: "es"}},
	}
	server, err := New(cfg, db, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }), "test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	server.clusterRemoved.Store(true)
	response := httptest.NewRecorder()
	server.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" || called || !strings.Contains(response.Body.String(), "Este nodo se eliminó del clúster") {
		t.Fatalf("removed-node response = %d, cache=%q, handler called=%t", response.Code, response.Header().Get("Cache-Control"), called)
	}
}

func TestShutdown(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	cfg := &config.Config{
		DataDir: t.TempDir(),
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    0,
			Mode:    "production",
		},
	}

	s, err := New(cfg, db, nil, "1.2.3-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Shutdown should not error even when server has not started (httpServer.Shutdown on idle server)
	if err := s.Shutdown(); err != nil {
		t.Errorf("Shutdown returned unexpected error: %v", err)
	}
	if !s.isShuttingDown {
		t.Error("isShuttingDown should be true after Shutdown")
	}
}

type shutdownTrackingHandler struct {
	db             *store.DB
	closed         bool
	databaseClosed bool
}

func (h *shutdownTrackingHandler) ServeHTTP(http.ResponseWriter, *http.Request) {}

func (h *shutdownTrackingHandler) Close() error {
	h.closed = true
	var value int
	h.databaseClosed = h.db.QueryRowR(`SELECT 1`).Scan(&value) != nil
	return nil
}

func TestShutdownClosesHandler(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	handler := &shutdownTrackingHandler{db: db}
	cfg := &config.Config{DataDir: t.TempDir(), Server: config.ServerConfig{Address: "127.0.0.1", Port: 0, Mode: "production"}}
	s, err := New(cfg, db, handler, "1.2.3-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !handler.closed {
		t.Fatal("Shutdown did not close the HTTP handler")
	}
	if !handler.databaseClosed {
		t.Fatal("Shutdown closed the HTTP handler before the database")
	}
}

func TestGetHealthStatus_IsShuttingDown(t *testing.T) {
	s := newTestServer(t)
	s.isShuttingDown = true
	health := s.getHealthStatus()
	if health.Status != "shutting_down" {
		t.Errorf("status = %q, want shutting_down", health.Status)
	}
}

func TestGetHealthStatus_UnhealthyDisk(t *testing.T) {
	s := newTestServer(t)
	// Point DataDir at a non-writable path so disk check fails
	s.config.DataDir = "/nonexistent/path/that/does/not/exist"
	s.healthProbe.dataDir = s.config.DataDir
	s.healthProbe.Refresh(context.Background())
	health := s.getHealthStatus()
	if health.Status == "healthy" {
		t.Error("status should not be healthy when disk is not writable")
	}
	if health.Checks["disk"] != "error" {
		t.Errorf("disk check = %q, want error", health.Checks["disk"])
	}
}

// TestStart_InvalidAddress verifies that Start returns an error immediately when the
// listen address is invalid (port out of range), exercising the errChan path.
func TestStart_InvalidAddress(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	cfg := &config.Config{
		DataDir: t.TempDir(),
		Server: config.ServerConfig{
			Address: "127.0.0.1",
			Port:    99999, // invalid port
			Mode:    "production",
		},
	}

	s, err := New(cfg, db, nil, "1.2.3-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Start should return an error because port 99999 is out of valid range.
	err = s.Start()
	if err == nil {
		t.Error("Start with invalid address should return an error")
	}
}

func TestGetHealthStatus_DBError(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	cfg := &config.Config{
		DataDir: t.TempDir(),
		Server: config.ServerConfig{
			Mode: "production",
		},
	}

	s := &Server{
		config:    cfg,
		db:        db,
		startTime: time.Now(),
	}
	s.healthProbe = NewHealthProbe(db, cfg.DataDir, nil)

	// Close the DB so both cached health queries fail.
	_ = db.Close()
	s.healthProbe.Refresh(context.Background())

	health := s.getHealthStatus()
	if health.Status == "healthy" {
		t.Error("status should not be healthy when DB Ping fails")
	}
	if health.Checks["database"] != "error" {
		t.Errorf("database check = %q, want error", health.Checks["database"])
	}
}
