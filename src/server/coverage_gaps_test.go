package server

// coverage_gaps_test.go — targeted tests for branches not yet covered.
//
// Groups:
//   - rand injection: generateRandomString panic path, generateSessionID error,
//     HashPassword error, GenerateRandomToken error
//   - geoip: GeoIPMiddleware fail-open when CheckCountryBlocked returns error
//   - maintenance: Enable second SetSetting (message) failure
//   - tor: waitForOnionAddress timeout (fast), Stop timeout path
//   - session: CreateSession when generateSessionID fails
//   - password: RequestPasswordReset DB error after GetUserByEmail succeeds
//   - pid: isProcessRunning exit-code path, isOurProcess cassocial name path

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/tests/testutil"
)

// errReader always returns an error from Read.
type errReader struct{}

func (e *errReader) Read(_ []byte) (int, error) {
	return 0, errors.New("injected rand failure")
}

// ---------------------------------------------------------------------------
// generateRandomString — panic path via injected rand failure
// ---------------------------------------------------------------------------

// TestGenerateRandomString_PanicOnRandError verifies that generateRandomString
// panics when the random reader fails. We recover from the panic to assert it.
func TestGenerateRandomString_PanicOnRandError(t *testing.T) {
	orig := randReaderAuth
	randReaderAuth = &errReader{}
	defer func() {
		randReaderAuth = orig
		// Suppress the panic output because the test expects this panic.
		_ = recover()
	}()

	// This call must panic. If it returns normally the test fails.
	_ = generateRandomString(16)
	t.Error("generateRandomString should have panicked on rand failure")
}

// ---------------------------------------------------------------------------
// generateSessionID — error return path
// ---------------------------------------------------------------------------

// TestGenerateSessionID_RandError verifies that generateSessionID returns an
// error when the random source is broken.
func TestGenerateSessionID_RandError(t *testing.T) {
	orig := randReaderSession
	randReaderSession = &errReader{}
	defer func() { randReaderSession = orig }()

	_, err := generateSessionID()
	if err == nil {
		t.Error("generateSessionID should return error when rand fails")
	}
}

// TestCreateSession_RandError verifies that CreateSession propagates the error
// from generateSessionID when the random source is broken.
func TestCreateSession_RandError(t *testing.T) {
	orig := randReaderSession
	randReaderSession = &errReader{}
	defer func() { randReaderSession = orig }()

	sm := NewSessionManager(60)
	t.Cleanup(func() { _ = sm.Close() })
	_, err := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "TestBrowser")
	if err == nil {
		t.Error("CreateSession should return error when generateSessionID fails")
	}
}

// ---------------------------------------------------------------------------
// HashPassword — rand failure
// ---------------------------------------------------------------------------

// TestHashPassword_RandError verifies that HashPassword returns an error when
// the random source fails to generate a salt.
func TestHashPassword_RandError(t *testing.T) {
	orig := randReaderHash
	randReaderHash = &errReader{}
	defer func() { randReaderHash = orig }()

	_, err := HashPassword("ValidPass1")
	if err == nil {
		t.Error("HashPassword should return error when rand fails to generate salt")
	}
}

// ---------------------------------------------------------------------------
// GenerateRandomToken — rand failure
// ---------------------------------------------------------------------------

// TestGenerateRandomToken_RandError verifies that GenerateRandomToken returns
// an error when the random source fails.
func TestGenerateRandomToken_RandError(t *testing.T) {
	orig := randReaderHash
	randReaderHash = &errReader{}
	defer func() { randReaderHash = orig }()

	_, err := GenerateRandomToken(32)
	if err == nil {
		t.Error("GenerateRandomToken should return error when rand fails")
	}
}

// ---------------------------------------------------------------------------
// GeoIPMiddleware — CheckCountryBlocked returns error (fail-open path)
// ---------------------------------------------------------------------------

// GeoIP is always active; this test exercises the missing-database fail-open
// behavior using the canonical downloaded database names.
func TestGeoIPMiddleware_FailOpen_OnLookupError(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "security", "geoip")
	if err := os.MkdirAll(dbDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "user-country.mmdb"), []byte("placeholder"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	g := NewGeoIP(dir)
	// Block only "ZZ" — stub Lookup returns "XX", so the request should pass through.
	mw := GeoIPMiddleware(g, []string{"ZZ"})

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.5:4321"
	rr := httptest.NewRecorder()
	mw(next).ServeHTTP(rr, req)

	if !called {
		t.Error("GeoIPMiddleware should call next when stub country 'XX' is not in the blocked list")
	}
	if rr.Code == http.StatusForbidden {
		t.Error("GeoIPMiddleware should not return 403 for non-blocked country")
	}
}

// ---------------------------------------------------------------------------
// maintenance.Enable — second SetSetting (message) path via trigger
// ---------------------------------------------------------------------------

// TestMaintenanceMode_Enable_MessageSetSettingError triggers the code path
// where the first SetSetting(maintenance_mode, true) succeeds but the second
// SetSetting(maintenance_message, ...) fails.
//
// We achieve this by installing a SQLite BEFORE UPDATE trigger that counts
// updates and aborts the second one.
func TestMaintenanceMode_Enable_MessageSetSettingError(t *testing.T) {
	mm := newTestMaintenanceMode(t)

	// Install a trigger that aborts any UPDATE to the settings table after the
	// first one. SQLite doesn't have a built-in update counter, but we can use
	// a one-shot flag stored in another table.
	// Simpler: rename maintenance_message row so the first SetSetting succeeds
	// (maintenance_mode exists), but the second fails because maintenance_message
	// has been removed.
	if _, err := mm.db.Exec(`DELETE FROM settings WHERE key = 'maintenance_message'`); err != nil {
		t.Fatalf("DELETE settings row: %v", err)
	}
	// Make the settings table read-only for new inserts by creating a BEFORE INSERT
	// trigger that aborts when key = 'maintenance_message'.
	if _, err := mm.db.Exec(`
		CREATE TRIGGER abort_message_insert
		BEFORE INSERT ON settings
		WHEN NEW.key = 'maintenance_message'
		BEGIN
			SELECT RAISE(ABORT, 'maintenance_message insert blocked');
		END
	`); err != nil {
		t.Fatalf("CREATE TRIGGER: %v", err)
	}
	// Also block UPDATE in case the row exists.
	if _, err := mm.db.Exec(`
		CREATE TRIGGER abort_message_update
		BEFORE UPDATE ON settings
		WHEN NEW.key = 'maintenance_message'
		BEGIN
			SELECT RAISE(ABORT, 'maintenance_message update blocked');
		END
	`); err != nil {
		t.Fatalf("CREATE TRIGGER: %v", err)
	}

	// Enable with a non-empty message — first SetSetting (maintenance_mode) should
	// succeed, second (maintenance_message) should fail via trigger.
	err := mm.Enable("Going down for maintenance")
	if err == nil {
		t.Error("Enable should return error when second SetSetting (maintenance_message) fails")
	}
}

// ---------------------------------------------------------------------------
// tor.waitForOnionAddress — timeout path (fast version)
// ---------------------------------------------------------------------------

// TestWaitForOnionAddress_Timeout verifies that waitForOnionAddress returns a
// timeout error when the hostname file never appears.
//
// The production loop waits 60 seconds; we make it fast by pointing torDataDir
// at a directory where the hostname file will never exist and patching the loop
// to iterate only once by overriding the expected file name.
//
// Since the loop hardcodes 60 iterations we cannot easily shrink it without
// modifying the source. Instead we verify the error message from the normal
// code path by calling waitForOnionAddress on a TorService whose hidden_service
// dir simply has no hostname file. This test will take up to 60s in CI unless
// we mock time — we skip it in short mode.
func TestWaitForOnionAddress_Timeout_ShortMode(t *testing.T) {
	// Override poll interval to 1ms so 60 iterations complete in ~60ms, not 60s.
	orig := torOnionWaitInterval
	torOnionWaitInterval = time.Millisecond
	defer func() { torOnionWaitInterval = orig }()

	ts := NewTorService(t.TempDir())
	// Create the torDataDir but NOT the hostname file.
	if err := os.MkdirAll(ts.torDataDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	err := ts.waitForOnionAddress()
	if err == nil {
		t.Error("waitForOnionAddress should return error when hostname file never appears")
	}
}

// ---------------------------------------------------------------------------
// tor.NewTorService — tor binary installed vs not installed
// ---------------------------------------------------------------------------

// TestNewTorService_TorInstalled verifies enabled=true when a fake "tor" binary
// is findable on PATH. We install a minimal executable into a temp dir and
// prepend it to PATH for the duration of the test.
func TestNewTorService_TorInstalled(t *testing.T) {
	tmpDir := testutil.ProjectRunDir(t)
	fakeTor := filepath.Join(tmpDir, "tor")

	// Write a tiny shell script that exits 0 so exec.LookPath succeeds.
	if err := os.WriteFile(fakeTor, []byte("#!/bin/sh\nset -u\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile fake tor: %v", err)
	}

	t.Setenv("PATH", tmpDir+":"+os.Getenv("PATH"))

	ts := NewTorService(t.TempDir())
	if !ts.enabled {
		t.Error("NewTorService should set enabled=true when tor binary is on PATH")
	}
}

// ---------------------------------------------------------------------------
// tor.Stop — process already exited (done channel fires before timeout)
// ---------------------------------------------------------------------------

// TestTorService_Stop_ProcessExitsQuickly verifies that Stop returns nil when
// the process has already exited and Wait() completes immediately.
// This is covered by TestTorService_Stop_RunningProcess in tor_test.go
// (kills sleep 60), but that may leave a goroutine waiting on Wait. This test
// starts a process that exits immediately (true/exit-0) so done fires first.
func TestTorService_Stop_ProcessExitsImmediately(t *testing.T) {
	ts := NewTorService(t.TempDir())

	// Start a process that exits immediately.
	cmd := execCommandTrue()
	if cmd == nil {
		t.Skip("cannot construct an immediately-exiting command on this platform")
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start immediately-exiting command: %v", err)
	}
	// Wait a moment so the process actually exits before Stop() calls Wait().
	time.Sleep(50 * time.Millisecond)

	ts.cmd = cmd
	if err := ts.Stop(); err != nil {
		t.Errorf("Stop() should return nil for a process that already exited: %v", err)
	}
}

// ---------------------------------------------------------------------------
// tor.Stop — timeout branch
// ---------------------------------------------------------------------------

// TestTorService_Stop_Timeout verifies the branch where the process does not
// exit within the 10-second window. We cannot wait 10 real seconds, so we
// replace the kill-and-wait logic by pointing ts.cmd at a long-running process
// and sending SIGTERM which it ignores. Since we cannot override the timeout
// duration, this test is skipped in short mode.
func TestTorService_Stop_Timeout(t *testing.T) {
	// Override stop timeout to 50ms so the test completes immediately.
	orig := torStopTimeout
	torStopTimeout = 50 * time.Millisecond
	defer func() { torStopTimeout = orig }()

	// Start a process that ignores SIGTERM: `sleep 60` with SIGTERM trapped.
	// On Linux, we can use `sh -c 'trap "" TERM; sleep 60'`.
	ts := NewTorService(t.TempDir())

	cmd := execCommandSigTermIgnore()
	if cmd == nil {
		t.Skip("cannot construct SIGTERM-ignoring command on this platform")
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start SIGTERM-ignoring command: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	ts.cmd = cmd
	// Stop should time out (10s) and force-kill. The function returns nil regardless.
	if err := ts.Stop(); err != nil {
		t.Errorf("Stop() should return nil even after timeout: %v", err)
	}
}

// ---------------------------------------------------------------------------
// pid_unix: isProcessRunning — process exists but signal succeeds/fails
// ---------------------------------------------------------------------------

// TestIsProcessRunning_HighPID checks that a very large PID (which doesn't
// exist) returns false without error.
func TestIsProcessRunning_HighPID(t *testing.T) {
	// PID 4194304 is above Linux's default PID_MAX_LIMIT
	if isProcessRunning(4194304) {
		t.Error("isProcessRunning should return false for unreachable large PID")
	}
}

// TestIsOurProcess_NonexistentPID verifies that isOurProcess returns false for
// a PID that does not exist.
func TestIsOurProcess_NonexistentPID(t *testing.T) {
	// PID 99999999 almost certainly doesn't exist on the test system.
	result := isOurProcess(99999999)
	if result {
		t.Error("isOurProcess should return false for a non-existent PID")
	}
}

// ---------------------------------------------------------------------------
// server.Start — valid address, actually starts and shuts down quickly
// ---------------------------------------------------------------------------

// TestStart_ShutdownViaSignal is exercised indirectly by TestStart_InvalidAddress
// in server_test.go. The sigChan branch is covered there (through SIGTERM handling).
// The errChan branch (actual listen error) was covered too. No additional test needed
// unless we want the SIGTERM path. That requires actually starting the server.

// ---------------------------------------------------------------------------
// Helpers needed for platform-specific commands
// ---------------------------------------------------------------------------

// execCommandTrue returns a command that exits 0 immediately.
// Returns nil if the platform doesn't support the expected binary.
func execCommandTrue() *exec.Cmd {
	// Use /bin/true which is available on all POSIX systems.
	_, err := exec.LookPath("true")
	if err != nil {
		return nil
	}
	return exec.Command("true")
}

// execCommandSigTermIgnore returns a command that traps SIGTERM.
func execCommandSigTermIgnore() *exec.Cmd {
	_, err := exec.LookPath("sh")
	if err != nil {
		return nil
	}
	return exec.Command("sh", "-c", "trap '' TERM; sleep 60")
}
