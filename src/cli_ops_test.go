package main

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestSystemdUserUnitPath(t *testing.T) {
	tests := []struct {
		name        string
		home        string
		serviceName string
		want        string
	}{
		{name: "valid", home: "/home/alice", serviceName: "cassocial", want: "/home/alice/.config/systemd/user/cassocial.service"},
		{name: "missing home", serviceName: "cassocial"},
		{name: "missing service name", home: "/home/alice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := systemdUserUnitPath(tt.home, tt.serviceName); got != tt.want {
				t.Errorf("systemdUserUnitPath(%q, %q) = %q, want %q", tt.home, tt.serviceName, got, tt.want)
			}
		})
	}
}

func TestConfirmMaintenanceRestoreRejectsNonInteractiveInput(t *testing.T) {
	if confirmMaintenanceRestore("backup.tar.gz") {
		t.Fatal("restore confirmation accepted non-interactive input")
	}
}

func TestSystemctlArgsForUser(t *testing.T) {
	tests := []struct {
		name     string
		userMode bool
		want     []string
	}{
		{name: "system service", want: []string{"restart", "cassocial"}},
		{name: "user service", userMode: true, want: []string{"--user", "restart", "cassocial"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := systemctlArgsForUser(tt.userMode, "restart", "cassocial")
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("systemctlArgsForUser() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestValidateUnprivilegedPort(t *testing.T) {
	tests := []struct {
		port    int
		wantErr bool
	}{
		{port: 0},
		{port: 1023, wantErr: true},
		{port: 1024},
		{port: 64580},
	}
	for _, tt := range tests {
		if err := validateUnprivilegedPort(tt.port); (err != nil) != tt.wantErr {
			t.Errorf("validateUnprivilegedPort(%d) error = %v, want error %t", tt.port, err, tt.wantErr)
		}
	}
}

func TestExtractBackupFilename(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no filename", args: []string{"--password", "secret"}},
		{name: "filename before password", args: []string{"/backups/nightly.tar.gz", "--password", "secret"}, want: "/backups/nightly.tar.gz"},
		{name: "filename after password", args: []string{"--password=secret", "/backups/nightly.tar.gz"}, want: "/backups/nightly.tar.gz"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := extractBackupFilename(test.args); got != test.want {
				t.Errorf("extractBackupFilename(%q) = %q, want %q", test.args, got, test.want)
			}
		})
	}
}

func TestExtractBackupOptions(t *testing.T) {
	got := extractBackupOptions([]string{"--include-ssl", "archive.tar.gz", "--include-data"})
	if !got.IncludeSSL || !got.IncludeData {
		t.Fatalf("extractBackupOptions() = %+v, want both optional content flags", got)
	}
	if got := extractBackupOptions(nil); got.IncludeSSL || got.IncludeData {
		t.Fatalf("extractBackupOptions(nil) = %+v, want default options", got)
	}
}

func TestServiceTemplateReplacerAndExecutableFiles(t *testing.T) {
	cfg := &config.Config{
		ConfigDir: "/tmp/cassocial-config",
		DataDir:   "/tmp/cassocial-data",
		CacheDir:  "/tmp/cassocial-cache",
		LogDir:    "/tmp/cassocial-log",
		BackupDir: "/tmp/cassocial-backup",
	}
	unit := serviceTemplateReplacer(cfg, "/usr/local/bin/cassocial", "cassocial").Replace(systemdUnitTemplate)
	for _, expected := range []string{
		"ExecStart=/usr/local/bin/cassocial",
		"Documentation=" + config.ProjectDocsURL,
		"--config /tmp/cassocial-config",
		"--data /tmp/cassocial-data",
		"/var/run/casapps/cassocial/cassocial.pid",
	} {
		if !strings.Contains(unit, expected) {
			t.Errorf("service unit is missing %q", expected)
		}
	}
	if strings.Contains(unit, "{") {
		t.Fatal("service unit contains an unresolved template placeholder")
	}
	userUnit := serviceTemplateReplacer(cfg, "/usr/local/bin/cassocial", "cassocial").Replace(systemdUserUnitTemplate)
	if !strings.Contains(userUnit, "Documentation="+config.ProjectDocsURL) || strings.Contains(userUnit, "{") {
		t.Fatalf("systemd user unit documentation link is missing or unresolved: %s", userUnit)
	}

	root := t.TempDir()
	target := filepath.Join(root, "service", "run")
	if code := writeExecutable(target, []byte("#!/bin/sh\nexit 0\n")); code != 0 {
		t.Fatalf("writeExecutable() = %d, want 0", code)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Errorf("service file permissions = %o, want 755", info.Mode().Perm())
	}
	parentFile := filepath.Join(root, "parent-file")
	if err := os.WriteFile(parentFile, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := writeExecutable(filepath.Join(parentFile, "service"), []byte("not a directory")); code != 1 {
		t.Errorf("writeExecutable() with file parent = %d, want 1", code)
	}
}

func TestEnsureServiceLink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "service")
	if err := os.WriteFile(target, []byte("service"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "enabled", "cassocial")
	if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
		t.Fatal(err)
	}
	if code := ensureServiceLink(target, link); code != 0 {
		t.Fatalf("ensureServiceLink() create = %d, want 0", code)
	}
	if code := ensureServiceLink(target, link); code != 0 {
		t.Fatalf("ensureServiceLink() existing correct link = %d, want 0", code)
	}
	other := filepath.Join(root, "other")
	if err := os.WriteFile(other, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if code := ensureServiceLink(target, link); code != 1 {
		t.Errorf("ensureServiceLink() unexpected target = %d, want 1", code)
	}
}

func TestMaintenanceAndUpdateCommandValidation(t *testing.T) {
	cfg := &config.Config{}
	help := captureStdout(t, func() {
		if code := handleMaintenance("--help", cfg, "test", "", nil); code != 0 {
			t.Errorf("maintenance help = %d, want 0", code)
		}
	})
	for _, expected := range []string{"Exit Codes", "65  invalid input data", "78  configuration cannot be used"} {
		if !strings.Contains(help, expected) {
			t.Errorf("maintenance help is missing %q", expected)
		}
	}
	setupConfig := &config.Config{ConfigDir: t.TempDir()}
	if code := handleMaintenance("setup", setupConfig, "test", "", nil); code != 0 {
		t.Errorf("maintenance setup = %d, want 0", code)
	}
	if _, err := server.OpenSetupTokenStore(setupConfig.ConfigDir); err != nil {
		t.Errorf("first-run maintenance setup did not initialize a private token: %v", err)
	}
	if code := handleMaintenance("mode", cfg, "test", "", nil); code != 1 {
		t.Errorf("maintenance mode without action = %d, want 1", code)
	}
	if code := handleMaintenance("secret", cfg, "test", "", []string{"unknown"}); code != 2 {
		t.Errorf("maintenance secret with invalid operation = %d, want 2", code)
	}
	if code := runMaintenanceSecretRotation(cfg, []string{"encryption_key", "--confirm=encryption_key", "--reason=short"}); code != 2 {
		t.Errorf("secret rotation with invalid reason = %d, want 2", code)
	}
	if code := handleMaintenance("unknown", cfg, "test", "", nil); code != 1 {
		t.Errorf("unknown maintenance command = %d, want 1", code)
	}
	if code := handleMaintenance("update", nil, "test", "", nil); code != 1 {
		t.Errorf("maintenance update without config = %d, want 1", code)
	}
	if code := handleUpdate("unknown", nil, cfg); code != 1 {
		t.Errorf("unknown update command = %d, want 1", code)
	}
	if code := handleUpdate("branch", nil, cfg); code != 1 {
		t.Errorf("update branch without channel = %d, want 1", code)
	}
	if code := handleUpdate("branch", []string{"unsupported"}, cfg); code != 1 {
		t.Errorf("update branch with invalid channel = %d, want 1", code)
	}
	if code := runMaintenanceAdoptSQLiteSplit(cfg, ""); code != 1 {
		t.Errorf("SQLite adoption with non-SQLite driver = %d, want 1", code)
	}
	cfg.ConfigDir = t.TempDir()
	setupTokenStore, setupToken, err := server.EnsureSetupToken(cfg.ConfigDir)
	if err != nil {
		t.Fatalf("create pending setup token: %v", err)
	}
	if code := runMaintenanceSetupToken(cfg); code != 1 {
		t.Errorf("setup-token without an interactive TTY = %d, want 1", code)
	}
	if !setupTokenStore.Validate(setupToken) {
		t.Error("non-TTY setup-token command changed the pending token")
	}
	secret := []byte("temporary-secret")
	zeroSecret(secret)
	if strings.Trim(string(secret), "\x00") != "" {
		t.Errorf("zeroSecret() left secret data: %v", secret)
	}
}

func TestAppendMaintenanceAuditWritesRootRecoveryEvent(t *testing.T) {
	logDir := t.TempDir()
	if err := appendMaintenanceAudit(logDir, "admin.mfa_recovered", "primary-admin", map[string]string{"actor": "root"}); err != nil {
		t.Fatalf("appendMaintenanceAudit: %v", err)
	}
	contents, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	for _, expected := range []string{`"level":"audit"`, `"user_id":"primary-admin"`, `"admin.mfa_recovered on server_admin"`, `"actor":"root"`} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("audit event missing %q: %s", expected, contents)
		}
	}
	info, err := os.Stat(filepath.Join(logDir, "audit.log"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("audit mode = %v, %v; want 0600", info, err)
	}
}

func TestDownloadFile(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/download" {
			_, _ = w.Write([]byte("verified test payload"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	originalDownloadClient := updateDownloadHTTPClient
	updateDownloadHTTPClient = server.Client()
	t.Cleanup(func() {
		updateDownloadHTTPClient = originalDownloadClient
	})

	destination := filepath.Join(t.TempDir(), "cassocial-update")
	if err := downloadFile(server.URL+"/download", destination); err != nil {
		t.Fatalf("downloadFile() = %v", err)
	}
	data, err := os.ReadFile(destination)
	if err != nil || string(data) != "verified test payload" {
		t.Fatalf("downloaded file = %q, %v", data, err)
	}
	if err := downloadFile(server.URL+"/missing", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("downloadFile() accepted a non-200 response")
	}
}

func TestHandleStatusUsesConfiguredHealthEndpoint(t *testing.T) {
	requestPath := ""
	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer statusServer.Close()
	cfg := configForStatusServer(t, statusServer.URL)
	cfg.Server.PortPair = true
	cfg.Server.HTTPSPort = 4443
	if code := handleStatus(cfg, ""); code != 0 {
		t.Fatalf("handleStatus() = %d, want 0", code)
	}
	if requestPath != "/server/healthz" {
		t.Errorf("health request path = %q, want /server/healthz", requestPath)
	}
}

func TestHandleStatusReportsUnhealthyAndUnavailableServers(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		close      bool
	}{
		{name: "unhealthy status", statusCode: http.StatusServiceUnavailable},
		{name: "connection failure", close: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.statusCode)
			}))
			cfg := configForStatusServer(t, statusServer.URL)
			if test.close {
				statusServer.Close()
			} else {
				defer statusServer.Close()
			}
			if code := handleStatus(cfg, ""); code != 1 {
				t.Errorf("handleStatus() = %d, want 1", code)
			}
		})
	}
}

func TestHandleStatusRejectsMissingConfigurationAndPIDFile(t *testing.T) {
	if code := handleStatus(nil, ""); code != 1 {
		t.Errorf("handleStatus(nil, empty PID path) = %d, want 1", code)
	}
	if code := handleStatus(&config.Config{}, filepath.Join(t.TempDir(), "missing.pid")); code != 1 {
		t.Errorf("handleStatus() with missing PID file = %d, want 1", code)
	}
}

func configForStatusServer(t *testing.T, serverURL string) *config.Config {
	t.Helper()
	address, portText, err := net.SplitHostPort(strings.TrimPrefix(serverURL, "http://"))
	if err != nil {
		t.Fatalf("split test server URL %q: %v", serverURL, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse test server port %q: %v", portText, err)
	}
	cfg := &config.Config{}
	cfg.Server.Address = address
	cfg.Server.Port = port
	return cfg
}

func TestDaemonChildArgsRemovesDaemonFlags(t *testing.T) {
	got := daemonChildArgs([]string{"--daemon", "--config", "/tmp/config", "--daemon=true", "--help"})
	want := []string{"--config", "/tmp/config", "--help"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("daemonChildArgs() = %v, want %v", got, want)
	}
}

func TestReadPromptLine(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "trimmed input", input: "  operator confirmation  \n", want: "operator confirmation"},
		{name: "empty input", input: "\n", wantErr: true},
		{name: "whitespace input", input: " \t \n", wantErr: true},
		{name: "end of input", input: "partial", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output strings.Builder
			got, err := readPromptLine(bufio.NewReader(strings.NewReader(test.input)), &output, "Confirm: ")
			if (err != nil) != test.wantErr {
				t.Fatalf("readPromptLine() error = %v, want error %t", err, test.wantErr)
			}
			if got != test.want {
				t.Errorf("readPromptLine() = %q, want %q", got, test.want)
			}
			if output.String() != "Confirm: " {
				t.Errorf("prompt output = %q, want %q", output.String(), "Confirm: ")
			}
		})
	}
	if _, err := readPromptLine(bufio.NewReader(strings.NewReader("input\n")), failingPromptWriter{}, "Confirm: "); err == nil {
		t.Error("readPromptLine() accepted a prompt writer failure")
	}
}

func TestReadMaintenanceSecretRejectsNonTerminalInput(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatalf("create non-terminal stdin pipe: %v", err)
	}
	t.Cleanup(func() {
		if err := readEnd.Close(); err != nil {
			t.Errorf("close non-terminal stdin reader: %v", err)
		}
		if err := writeEnd.Close(); err != nil {
			t.Errorf("close non-terminal stdin writer: %v", err)
		}
	})
	previousStdin := os.Stdin
	os.Stdin = readEnd
	t.Cleanup(func() { os.Stdin = previousStdin })
	if secret, err := readMaintenanceSecret("unused prompt: "); err == nil {
		zeroSecret(secret)
		t.Fatal("readMaintenanceSecret() accepted non-terminal stdin")
	}
}

func TestZeroSecretHandlesNilEmptyAndPopulatedSlices(t *testing.T) {
	zeroSecret(nil)
	zeroSecret([]byte{})
	secret := []byte("sensitive value")
	zeroSecret(secret)
	if !reflect.DeepEqual(secret, make([]byte, len(secret))) {
		t.Errorf("zeroSecret() left non-zero bytes: %v", secret)
	}
}

type failingPromptWriter struct{}

func (failingPromptWriter) Write([]byte) (int, error) {
	return 0, errors.New("prompt output failed")
}

func TestSystemdUnitPathForCurrentUserIsAvailable(t *testing.T) {
	if path := systemdUnitPathForCurrentUser(); path == "" {
		t.Fatal("systemdUnitPathForCurrentUser() returned an empty path")
	}
}

func TestHandleServiceDispatchesHelpAndRejectsUnknownCommand(t *testing.T) {
	if code := handleService("--help", &config.Config{}); code != 0 {
		t.Errorf("handleService(--help) = %d, want 0", code)
	}
	if code := handleService("start-extra", &config.Config{}); code != 1 {
		t.Errorf("handleService(start-extra) = %d, want 1", code)
	}
}

func TestMaintenanceSecretRotationRejectsInvalidArgumentsBeforeDatabaseAccess(t *testing.T) {
	longReason := strings.Repeat("x", 501)
	cfg := &config.Config{Server: config.ServerConfig{OperatorToken: "test-operator-token"}}
	tests := []struct {
		name string
		args []string
		want int
	}{
		{name: "missing key", want: 2},
		{name: "unsupported key", args: []string{"cookie_signing_key"}, want: 2},
		{name: "unknown option", args: []string{"encryption_key", "--other=value"}, want: 2},
		{name: "confirm missing value", args: []string{"encryption_key", "--confirm"}, want: 2},
		{name: "reason missing value", args: []string{"encryption_key", "--reason"}, want: 2},
		{name: "confirmation mismatch", args: []string{"encryption_key", "--confirm=wrong", "--reason=rotation requested"}, want: 1},
		{name: "installation secret confirmation mismatch", args: []string{"installation_secret", "--confirm=wrong", "--reason=rotation requested"}, want: 1},
		{name: "reason too short", args: []string{"encryption_key", "--confirm=encryption_key", "--reason=short"}, want: 2},
		{name: "installation secret reason too short", args: []string{"installation_secret", "--confirm=installation_secret", "--reason=short"}, want: 2},
		{name: "reason too long", args: []string{"encryption_key", "--confirm=encryption_key", "--reason=" + longReason}, want: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if code := runMaintenanceSecretRotation(cfg, test.args); code != test.want {
				t.Errorf("runMaintenanceSecretRotation(%q) = %d, want %d", test.args, code, test.want)
			}
		})
	}
}

func TestRunMaintenanceModeEnablesAndDisablesTemporaryDatabase(t *testing.T) {
	cfg := temporaryMaintenanceConfig(t)
	if code := runMaintenanceMode(cfg, "enable"); code != 0 {
		t.Fatalf("runMaintenanceMode(enable) = %d, want 0", code)
	}
	if code := runMaintenanceMode(cfg, "disable"); code != 0 {
		t.Fatalf("runMaintenanceMode(disable) = %d, want 0", code)
	}
	if code := runMaintenanceMode(cfg, "not-a-mode"); code != 1 {
		t.Errorf("runMaintenanceMode(invalid value) = %d, want 1", code)
	}
}

func TestRunMaintenanceBackupTestReportsMissingArchives(t *testing.T) {
	cfg := &config.Config{BackupDir: t.TempDir()}
	if code := runMaintenanceBackupTest(cfg, "", ""); code != 1 {
		t.Errorf("runMaintenanceBackupTest() without a default archive = %d, want 1", code)
	}
	if code := runMaintenanceBackupTest(cfg, "missing.tar.gz", ""); code != 1 {
		t.Errorf("runMaintenanceBackupTest() with a missing archive = %d, want 1", code)
	}
}

func TestHandleMaintenanceBackupCreatesAndVerifiesTemporaryArchive(t *testing.T) {
	cfg := temporaryMaintenanceConfig(t)
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		t.Fatalf("create temporary data directory: %v", err)
	}
	dataFile := filepath.Join(cfg.DataDir, "user-upload.txt")
	if err := os.WriteFile(dataFile, []byte("temporary backup content"), 0600); err != nil {
		t.Fatalf("write temporary data file: %v", err)
	}
	filename := filepath.Join(cfg.BackupDir, "manual.tar.gz")
	if code := handleMaintenance("backup", cfg, "test-version", "", []string{filename, "--include-data"}); code != 0 {
		t.Fatalf("handleMaintenance(backup) = %d, want 0", code)
	}
	if info, err := os.Stat(filename); err != nil {
		t.Fatalf("backup archive was not created: %v", err)
	} else if info.Size() == 0 {
		t.Fatal("backup archive is empty")
	}
	if code := runMaintenanceBackupTest(cfg, filepath.Base(filename), ""); code != 0 {
		t.Errorf("runMaintenanceBackupTest(created archive) = %d, want 0", code)
	}
}

func TestRunMaintenanceBackupRejectsInvalidDestinationExtension(t *testing.T) {
	cfg := temporaryMaintenanceConfig(t)
	filename := filepath.Join(t.TempDir(), "backup.txt")
	if code := runMaintenanceBackup(cfg, "test-version", "", filename, service.BackupOptions{}); code != 1 {
		t.Fatalf("runMaintenanceBackup(invalid extension) = %d, want 1", code)
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Errorf("invalid destination exists or stat failed unexpectedly: %v", err)
	}
}

func TestRunMaintenanceRestoreWithoutDefaultArchiveFailsWithoutMutation(t *testing.T) {
	cfg := temporaryMaintenanceConfig(t)
	cfg.BackupDir = t.TempDir()
	cfg.Server.Address = "127.0.0.1"
	if code := runMaintenanceRestore(cfg, "test", "", "", ""); code != 1 {
		t.Errorf("runMaintenanceRestore() without a default archive = %d, want 1", code)
	}
}

func temporaryMaintenanceConfig(t *testing.T) *config.Config {
	t.Helper()
	root := t.TempDir()
	databasePath := filepath.Join(root, "server.db")
	backupDir := filepath.Join(root, "backups")
	db, err := store.ConnectWithDBDir("sqlite", databasePath, "", "", backupDir)
	if err != nil {
		t.Fatalf("connect temporary server database: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		_ = db.Close()
		t.Fatalf("initialize temporary server database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close temporary server database: %v", err)
	}
	return &config.Config{
		ConfigDir: root,
		DataDir:   root,
		BackupDir: backupDir,
		Database:  config.DatabaseConfig{Driver: "sqlite", Name: databasePath},
	}
}

func TestExtractPasswordFlagHandlesBothFormsAndMissingValue(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "empty"},
		{name: "equals", args: []string{"--password=secret"}, want: "secret"},
		{name: "separate value", args: []string{"--password", "secret"}, want: "secret"},
		{name: "missing separate value", args: []string{"--password"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := extractPasswordFlag(test.args); got != test.want {
				t.Errorf("extractPasswordFlag(%q) = %q, want %q", test.args, got, test.want)
			}
		})
	}
}

func TestRunUpdateBranchAcceptsOnlySupportedChannels(t *testing.T) {
	root := t.TempDir()
	cfg, err := config.LoadWithDirectories(filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "log"), filepath.Join(root, "backup"))
	if err != nil {
		t.Fatalf("LoadWithDirectories() error = %v", err)
	}
	for _, test := range []struct{ input, want string }{{"stable", "stable"}, {"beta", "beta"}, {"daily", "devel"}, {"rolling", "devel"}, {"dev", "devel"}, {"development", "devel"}} {
		if code := runUpdateBranch(cfg, test.input); code != 0 {
			t.Errorf("runUpdateBranch(%q) = %d, want 0", test.input, code)
		}
		if cfg.Server.Update.Branch != test.want {
			t.Errorf("stored branch after %q = %q, want %q", test.input, cfg.Server.Update.Branch, test.want)
		}
		data, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
		if err != nil {
			t.Fatalf("read saved config: %v", err)
		}
		if !strings.Contains(string(data), "branch: "+test.want) {
			t.Errorf("saved server.yml did not contain canonical branch %q", test.want)
		}
	}
	if code := runUpdateBranch(cfg, "unsupported"); code != 1 {
		t.Errorf("runUpdateBranch(unsupported) = %d, want 1", code)
	}
}

func TestRunUpdateBranchDoesNotSaveWhenDatabaseConnectionFails(t *testing.T) {
	configDir := t.TempDir()
	cfg := &config.Config{
		ConfigDir: configDir,
		DataDir:   t.TempDir(),
		BackupDir: t.TempDir(),
		Database:  config.DatabaseConfig{Driver: "unsupported"},
	}
	cfg.Server.Update.Branch = "stable"
	if code := runUpdateBranch(cfg, "beta"); code != 1 {
		t.Fatalf("runUpdateBranch() = %d, want 1", code)
	}
	if cfg.Server.Update.Branch != "stable" {
		t.Fatalf("branch changed after database connection failure: %q", cfg.Server.Update.Branch)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("server.yml was written after database connection failure: %v", err)
	}
}

func TestMaintenanceSetupCompleteUsesPersistedCompletionState(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{
		ConfigDir: filepath.Join(root, "config"),
		DataDir:   filepath.Join(root, "data"),
		BackupDir: filepath.Join(root, "backups"),
	}
	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Database.Driver = "sqlite"
	cfg.Database.URL = filepath.Join(root, "server.db")
	complete, err := maintenanceSetupComplete(cfg)
	if err != nil || complete {
		t.Fatalf("maintenanceSetupComplete() = (%t, %v), want false, nil", complete, err)
	}
	db, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), "", cfg.BackupDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.CreateServerAdmin(&store.ServerAdmin{Username: "primary", Email: "primary@example.test", PasswordHash: "hash", IsPrimary: true}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	complete, err = maintenanceSetupComplete(cfg)
	if err != nil || complete {
		t.Fatalf("maintenanceSetupComplete() with a pending admin = (%t, %v), want false, nil", complete, err)
	}
	db, err = store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), "", cfg.BackupDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("initialized", "true"); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	complete, err = maintenanceSetupComplete(cfg)
	if err != nil || !complete {
		t.Fatalf("maintenanceSetupComplete() = (%t, %v), want true, nil", complete, err)
	}
}
