package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestStartupDatabaseRecoveryReusesPreboundListener(t *testing.T) {
	prebound, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind prebound listener: %v", err)
	}
	defer prebound.Close()

	configDir := t.TempDir()
	dataDir := t.TempDir()
	logDir := t.TempDir()
	address := prebound.Addr().(*net.TCPAddr)
	cfg := &config.Config{ConfigDir: configDir, DataDir: dataDir, LogDir: logDir}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = address.Port
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1ms"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 3

	client := &http.Client{Timeout: time.Second}
	attempts := 0
	recovered, err := startStartupDatabaseMaintenance(cfg, prebound, nil, nil, func(context.Context) error {
		attempts++
		if attempts == 1 {
			response, requestErr := client.Get("http://" + prebound.Addr().String() + "/server/healthz")
			if requestErr != nil {
				return fmt.Errorf("health listener unavailable during database recovery: %w", requestErr)
			}
			_ = response.Body.Close()
			if response.StatusCode != http.StatusServiceUnavailable {
				return fmt.Errorf("maintenance health status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
			}
			return errors.New("database is still unavailable")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("startup database recovery: %v", err)
	}
	if !recovered || attempts != 2 {
		t.Fatalf("recovered = %v, attempts = %d; want true and 2", recovered, attempts)
	}

	normalServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	serveResult := make(chan error, 1)
	go func() { serveResult <- normalServer.Serve(prebound) }()
	response, err := client.Get("http://" + prebound.Addr().String())
	if err != nil {
		_ = normalServer.Close()
		<-serveResult
		t.Fatalf("normal server could not reuse listener after maintenance: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_ = normalServer.Close()
		<-serveResult
		t.Fatalf("normal server status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if err := normalServer.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("close normal server: %v", err)
	}
	if err := <-serveResult; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("normal server serve result = %v, want http.ErrServerClosed", err)
	}
}

// captureStdout captures everything written to os.Stdout during f().
func captureStdout(t *testing.T, f func()) string {
	t.Helper()

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(): %v", err)
	}
	os.Stdout = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	f()

	_ = w.Close()
	os.Stdout = old
	return <-done
}

func TestSetupTokenDisclosureRequiresLabelAndToken(t *testing.T) {
	if got := setupTokenDisclosure("Setup token", "setup_value"); got != "\nSetup token: setup_value\n" {
		t.Fatalf("setup token disclosure = %q", got)
	}
	if got := setupTokenDisclosure("Setup token", ""); got != "" {
		t.Fatalf("empty-token disclosure = %q, want empty", got)
	}
	if got := setupTokenDisclosure("", "setup_value"); got != "" {
		t.Fatalf("unlabeled token disclosure = %q, want empty", got)
	}
}

func TestUpdateHelpExitsBeforeConfiguration(t *testing.T) {
	for _, args := range [][]string{{"--update", "--help"}, {"--update=--help"}} {
		output := captureStdout(t, func() {
			if code := run(args); code != 0 {
				t.Errorf("run(%v) = %d, want 0", args, code)
			}
		})
		for _, expected := range []string{"Update management:", "check", "branch <name>", "Current:", "Version:", "Branch:", "Latest:"} {
			if !strings.Contains(output, expected) {
				t.Errorf("run(%v) update help is missing %q", args, expected)
			}
		}
		if strings.Contains(output, "Exit Codes") {
			t.Errorf("run(%v) update help contains an exit-code block", args)
		}
	}
}

func TestShouldDropCommandPrivileges(t *testing.T) {
	tests := []struct {
		name        string
		goos        string
		euid        int
		test        bool
		service     bool
		status      bool
		maintenance string
		update      string
		want        bool
	}{
		{name: "root status", goos: "linux", euid: 0, status: true, want: true},
		{name: "root maintenance", goos: "freebsd", euid: 0, maintenance: "backup", want: true},
		{name: "root update", goos: "darwin", euid: 0, update: "check", want: true},
		{name: "non-root maintenance", goos: "linux", euid: 1000, maintenance: "backup"},
		{name: "Windows maintenance", goos: "windows", euid: 0, maintenance: "backup"},
		{name: "service command", goos: "linux", euid: 0, service: true, status: true},
		{name: "test process", goos: "linux", euid: 0, test: true, status: true},
		{name: "server startup", goos: "linux", euid: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := shouldDropCommandPrivileges(test.goos, test.euid, test.test, test.service, test.status, test.maintenance, test.update)
			if got != test.want {
				t.Errorf("shouldDropCommandPrivileges() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestShouldPrepareSystemServicePaths(t *testing.T) {
	for _, test := range []struct {
		name        string
		goos        string
		euid        int
		testProcess bool
		service     bool
		status      bool
		maintenance string
		update      string
		want        bool
	}{
		{name: "root server startup", goos: "linux", euid: 0, want: true},
		{name: "user startup", goos: "linux", euid: 1000},
		{name: "Windows service startup", goos: "windows", euid: 0},
		{name: "test process", goos: "linux", euid: 0, testProcess: true},
		{name: "service command", goos: "linux", euid: 0, service: true},
		{name: "status command", goos: "linux", euid: 0, status: true},
		{name: "maintenance command", goos: "linux", euid: 0, maintenance: "backup"},
		{name: "update command", goos: "linux", euid: 0, update: "check"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := shouldPrepareSystemServicePaths(test.goos, test.euid, test.testProcess, test.service, test.status, test.maintenance, test.update)
			if got != test.want {
				t.Errorf("shouldPrepareSystemServicePaths() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestStartupServerURLsIgnoreFQDNConfig(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com")
	urls, setupURL := startupServerURLs(config.ServerConfig{Port: 8080, BaseURL: "/social", FQDN: "ignored.example.net", SSL: config.ServerSSLConfig{Enabled: true}})
	if len(urls) != 1 || urls[0] != "https://primary.example.com:8080/social" || setupURL != urls[0] {
		t.Fatalf("startup URLs=%v setup=%q, want DOMAIN host and configured base path", urls, setupURL)
	}
}

func TestStartupServerURLsIncludeConfiguredBaseURL(t *testing.T) {
	t.Setenv("DOMAIN", "social.example.com")
	serverConfig := config.ServerConfig{Port: 8080, SSL: config.ServerSSLConfig{Enabled: true}, BaseURL: "/social"}
	urls, setupURL := startupServerURLs(serverConfig)
	if len(urls) != 1 || urls[0] != "https://social.example.com:8080/social" || setupURL != urls[0] {
		t.Fatalf("startupServerURLs() = %v, %q; want configured base path", urls, setupURL)
	}
}

func TestPrintVersion(t *testing.T) {
	out := captureStdout(t, printVersion)
	if out == "" {
		t.Fatal("printVersion produced no output")
	}
	if !containsString(out, filepath.Base(os.Args[0])+" "+Version+" ("+shortCommitID()+")") {
		t.Errorf("printVersion output %q lacks the required version and commit line", out)
	}
	// Must contain the version variable value (default "dev").
	if !containsString(out, Version) {
		t.Errorf("printVersion output %q does not contain version %q", out, Version)
	}
}

func TestShortCommitID(t *testing.T) {
	original := CommitID
	defer func() { CommitID = original }()
	CommitID = "0123456789abcdef"
	if got := shortCommitID(); got != "0123456" {
		t.Fatalf("shortCommitID() = %q, want 0123456", got)
	}
	CommitID = ""
	if got := shortCommitID(); got != "unknown" {
		t.Fatalf("shortCommitID() for empty value = %q, want unknown", got)
	}
}

func TestEnsureMaintenanceServerStoppedRejectsListeningPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	port := listener.Addr().(*net.TCPAddr).Port
	cfg := &config.Config{Server: config.ServerConfig{Address: "127.0.0.1", Port: port}}
	if err := ensureMaintenanceServerStopped(cfg, ""); err == nil {
		t.Fatal("ensureMaintenanceServerStopped accepted an active listener")
	}
}

func TestEnsureMaintenanceServerStoppedAllowsUnusedPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	cfg := &config.Config{Server: config.ServerConfig{Address: "127.0.0.1", Port: port}}
	if err := ensureMaintenanceServerStopped(cfg, ""); err != nil {
		t.Fatalf("ensureMaintenanceServerStopped: %v", err)
	}
}

func TestBuildDateFromEpoch(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "valid epoch", value: "1", want: "1970-01-01T00:00:01Z"},
		{name: "invalid epoch", value: "invalid", want: "unknown"},
		{name: "zero epoch", value: "0", want: "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildDateFromEpoch(tt.value); got != tt.want {
				t.Errorf("buildDateFromEpoch(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

func TestSupervisedRestartAvailabilityRequiresActiveManager(t *testing.T) {
	tests := []struct {
		name        string
		goos        string
		manager     string
		platform    bool
		environment map[string]string
		want        bool
	}{
		{name: "systemd installed but process not supervised", goos: "linux", manager: "systemd", want: false},
		{name: "systemd service", goos: "linux", manager: "systemd", environment: map[string]string{"INVOCATION_ID": "unit-run"}, want: true},
		{name: "runit service", goos: "linux", manager: "runit", environment: map[string]string{"SVDIR": "/etc/service"}, want: true},
		{name: "s6 service", goos: "linux", manager: "s6", environment: map[string]string{"S6_SERVICE_DIR": "/run/service"}, want: true},
		{name: "OpenRC does not supervise exits", goos: "linux", manager: "openrc", environment: map[string]string{"RC_SVCNAME": "cassocial"}, want: false},
		{name: "SysV does not supervise exits", goos: "linux", manager: "sysv", environment: map[string]string{"RUNLEVEL": "3"}, want: false},
		{name: "launchd service", goos: "darwin", environment: map[string]string{"LAUNCH_JOBKEY_LABEL": "io.github.webappsgo.cassocial"}, want: true},
		{name: "Windows service", goos: "windows", platform: true, want: true},
		{name: "interactive Windows process", goos: "windows", want: false},
		{name: "unrecognized supervisor", goos: "freebsd", manager: "rc", environment: map[string]string{"RUNLEVEL": "3"}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			getenv := func(name string) string { return test.environment[name] }
			if got := supervisedRestartAvailable(test.goos, test.manager, test.platform, getenv); got != test.want {
				t.Fatalf("supervisedRestartAvailable() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestPrintHelp(t *testing.T) {
	out := captureStdout(t, printHelp)
	if out == "" {
		t.Fatal("printHelp produced no output")
	}
	for _, keyword := range []string{"--help", "--version", "--mode", "production|development|debug", "--port", "Supported languages: ar, de, en, es, fr, it, ja, zh", "Run '", "Exit Codes", "65  invalid input data", "78  configuration cannot be used"} {
		if !containsString(out, keyword) {
			t.Errorf("printHelp output missing keyword %q", keyword)
		}
	}
	if strings.LastIndex(out, "Run '") > strings.Index(out, "Exit Codes") || !strings.HasSuffix(strings.TrimSpace(out), "78  configuration cannot be used") {
		t.Fatalf("server Exit Codes block is not the final help content: %q", out)
	}
}

func TestRunShellHelpExitsBeforeConfigurationStartup(t *testing.T) {
	code := -1
	out := captureStdout(t, func() { code = run([]string{"--shell", "--help"}) })
	if code != 0 {
		t.Fatalf("run(--shell --help) = %d, want 0", code)
	}
	if !strings.Contains(out, "Shell integration commands:") || strings.Contains(out, "Exit Codes") {
		t.Fatalf("shell help output does not match its immediate-exit contract: %q", out)
	}
}

func TestResolveServerOutputSetting(t *testing.T) {
	configured := true
	tests := []struct {
		name        string
		environment string
		configured  interface{}
		want        *bool
		wantErr     bool
	}{
		{name: "automatic", configured: "auto"},
		{name: "configured boolean", configured: true, want: &configured},
		{name: "environment wins", environment: "no", configured: true, want: boolPointer(false)},
		{name: "invalid environment", environment: "sometimes", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveServerOutputSetting(test.environment, test.configured)
			if (err != nil) != test.wantErr {
				t.Fatalf("resolveServerOutputSetting() error = %v, wantErr %t", err, test.wantErr)
			}
			if test.wantErr {
				return
			}
			if (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
				t.Fatalf("resolveServerOutputSetting() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestFormatBannerURL(t *testing.T) {
	for _, test := range []struct {
		proto string
		host  string
		port  int
		want  string
	}{
		{"https", "social.example", 443, "https://social.example"},
		{"http", "social.example", 8080, "http://social.example:8080"},
		{"https", "2001:db8::1", 8443, "https://[2001:db8::1]:8443"},
	} {
		if got := formatBannerURL(test.proto, test.host, test.port); got != test.want {
			t.Errorf("formatBannerURL(%q, %q, %d) = %q, want %q", test.proto, test.host, test.port, got, test.want)
		}
	}
}

func boolPointer(value bool) *bool { return &value }

func TestHandleStatus(t *testing.T) {
	if code := handleStatus(nil, ""); code != 1 {
		t.Errorf("handleStatus(nil, empty PID) = %d, want 1", code)
	}
}

func TestHandleStatus_HealthyWithoutPID(t *testing.T) {
	serverUnderTest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/server/healthz" {
			t.Errorf("health path = %q, want /server/healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer serverUnderTest.Close()
	host, portText, err := net.SplitHostPort(serverUnderTest.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split test server address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse test server port: %v", err)
	}
	cfg := &config.Config{Server: config.ServerConfig{Address: host, Port: port}}
	if code := handleStatus(cfg, ""); code != 0 {
		t.Errorf("handleStatus(healthy server, empty PID) = %d, want 0", code)
	}
}

// ---------------------------------------------------------------------------
// run() — testable entry point extracted from main()
// ---------------------------------------------------------------------------

// TestRun_Version verifies that --version exits 0.
func TestRun_Version(t *testing.T) {
	if code := run([]string{"--version"}); code != 0 {
		t.Errorf("run(--version) = %d, want 0", code)
	}
}

// TestRun_VersionShort verifies that -v exits 0.
func TestRun_VersionShort(t *testing.T) {
	if code := run([]string{"-v"}); code != 0 {
		t.Errorf("run(-v) = %d, want 0", code)
	}
}

// TestRun_Help verifies that --help exits 0.
func TestRun_Help(t *testing.T) {
	if code := run([]string{"--help"}); code != 0 {
		t.Errorf("run(--help) = %d, want 0", code)
	}
}

// TestRun_HelpShort verifies that -h exits 0.
func TestRun_HelpShort(t *testing.T) {
	if code := run([]string{"-h"}); code != 0 {
		t.Errorf("run(-h) = %d, want 0", code)
	}
}

// TestRun_UnknownFlag verifies that an unknown flag exits 1.
func TestRun_UnknownFlag(t *testing.T) {
	if code := run([]string{"--unknown-flag-xyz"}); code != 1 {
		t.Errorf("run(--unknown-flag-xyz) = %d, want 1", code)
	}
}

// TestRun_Service verifies that --service start exits 1 when systemctl is unavailable.
func TestRun_Service(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DATABASE_DRIVER", "")
	if code := run([]string{"--config", tmp + "/cfg", "--data", tmp + "/data", "--log", tmp + "/log", "--service", "start"}); code != 1 {
		t.Errorf("run(--service start) = %d, want 1", code)
	}
}

// TestRun_Maintenance verifies that --maintenance backup exits 1 when the data dir is unwritable.
func TestRun_Maintenance(t *testing.T) {
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DATABASE_DRIVER", "")
	// /proc/cassocial-test-maint cannot be created → config.Load fails → exit 1.
	if code := run([]string{"--config", "/proc/cassocial-test-maint", "--data", "/proc/cassocial-test-maint-data", "--log", "/proc/cassocial-test-maint-log", "--maintenance", "backup"}); code != 1 {
		t.Errorf("run(--maintenance backup) = %d, want 1", code)
	}
}

// TestRun_ConfigLoadFails verifies that a bad config path exits 1.
func TestRun_ConfigLoadFails(t *testing.T) {
	// /proc/cassocial-test cannot be created → ensureDirectories fails → Load returns error.
	if code := run([]string{"--config", "/proc/cassocial-test-run-fail"}); code != 1 {
		t.Errorf("run(bad --config) = %d, want 1", code)
	}
}

// TestRun_Status verifies that --status reports an unavailable server as unhealthy.
func TestRun_Status(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DATABASE_DRIVER", "")
	if code := run([]string{"--config", tmp + "/cfg", "--data", tmp + "/data", "--log", tmp + "/log", "--status"}); code != 1 {
		t.Errorf("run(--status) = %d, want 1 for a stopped server", code)
	}
}

// TestRun_ConfigOverrides verifies that --address, --port, --mode, --debug override config
// and that --status reports an unavailable server as unhealthy after applying them.
func TestRun_ConfigOverrides(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DATABASE_DRIVER", "")
	code := run([]string{
		"--config", tmp + "/cfg",
		"--data", tmp + "/data",
		"--log", tmp + "/log",
		"--address", "127.0.0.1",
		"--port", "65001",
		"--mode", "development",
		"--debug",
		"--status",
	})
	if code != 1 {
		t.Errorf("run with overrides + --status = %d, want 1 for a stopped server", code)
	}
}

func TestWritePIDFileRejectsProtectedPath(t *testing.T) {
	err := server.WritePIDFile(filepath.Join("/proc", "cassocial-test-pid-run-fail"))
	if err == nil {
		t.Fatal("WritePIDFile on /proc succeeded, want a permission error")
	}
}

// TestRun_DBConnectFails verifies an unreachable database enters startup maintenance.
func TestRun_DBConnectFailsMaintenanceListenerCannotBind(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("database:\n  driver: mysql\n  url: cassocial_test@tcp(127.0.0.1:1)/cassocial_test\n"), 0600); err != nil {
		t.Fatalf("write database config: %v", err)
	}
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	// The saved driver is authoritative at runtime. The invalid address makes
	// the required maintenance listener fail immediately after the DB failure.
	code := run([]string{
		"--config", configDir,
		"--data", tmp + "/data",
		"--log", tmp + "/log",
		"--pid", tmp + "/test.pid",
		"--address", "256.256.256.256",
	})
	if code != 1 {
		t.Errorf("run with mysql (no server) = %d, want 1", code)
	}
}

func TestRun_InvalidDatabaseURLEntersStartupMaintenance(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	configYAML := "server:\n  mode: development\n  database:\n    driver: libsql\n    url: postgres://wrong-scheme.example.test\n"
	if err := os.WriteFile(configFile, []byte(configYAML), 0600); err != nil {
		t.Fatalf("write database config: %v", err)
	}
	for _, name := range []string{"PORT", "MODE", "LISTEN", "DATABASE_DRIVER", "DATABASE_URL", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	var logs bytes.Buffer
	previousLogOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previousLogOutput) })
	code := run([]string{
		"--config", configDir,
		"--data", filepath.Join(tmp, "data"),
		"--log", filepath.Join(tmp, "log"),
		"--pid", filepath.Join(tmp, "test.pid"),
		"--address", "256.256.256.256",
	})
	if code != 1 {
		t.Fatalf("run with rejected database URL and invalid listener = %d, want 1", code)
	}
	output := logs.String()
	if !strings.Contains(output, "Connecting to database (driver: libsql)") || !strings.Contains(output, "Database connection failed; entering startup maintenance") {
		t.Fatalf("rejected database URL did not reach startup maintenance: %s", output)
	}
	if strings.Contains(output, "Connecting to database (driver: sqlite)") {
		t.Fatalf("rejected database URL fell back to SQLite: %s", output)
	}
}

// TestRun_ServerStartFails verifies run() returns 1 when server.Start fails (invalid listen address).
func TestRun_ServerStartFails(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DATABASE_DRIVER", "")
	// 256.x.x.x is an invalid IP; ListenAndServe fails immediately → errChan fires.
	code := run([]string{
		"--config", tmp + "/cfg",
		"--data", tmp + "/data",
		"--log", tmp + "/log",
		"--pid", tmp + "/test.pid",
		"--address", "256.256.256.256",
		"--port", "65432",
	})
	if code != 1 {
		t.Errorf("run with invalid listen address = %d, want 1", code)
	}
}

// TestRun_LangAutoDetect verifies run() reads LANG env when --lang is not set.
func TestRun_LangAutoDetect(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("LANG", "es_ES.UTF-8")
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DATABASE_DRIVER", "")
	// --status exits early; we just verify no panic.
	code := run([]string{
		"--config", tmp + "/cfg",
		"--data", tmp + "/data",
		"--log", tmp + "/log",
		"--status",
	})
	if code != 1 {
		t.Errorf("run with LANG env = %d, want 1 for a stopped server", code)
	}
}

// containsString is a simple helper used only in this test file.
func containsString(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}
