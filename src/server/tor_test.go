package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestNewTorService(t *testing.T) {
	dir := t.TempDir()
	ts := NewTorService(dir)
	if ts == nil {
		t.Fatal("NewTorService returned nil")
	}
	if ts.dataDir != dir {
		t.Errorf("dataDir = %q, want %q", ts.dataDir, dir)
	}
}

func TestResolveTorBinaryUsesPATHWhenUnset(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if resolved, err := resolveTorBinary(""); err == nil {
		t.Fatalf("resolveTorBinary() = %q, nil; want missing Tor when PATH has no binary", resolved)
	}
}

func TestTorServiceConfigureUsesCanonicalEnableAndBinarySettings(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "tor")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	service := NewTorServiceWithPaths(filepath.Join(dir, "config"), filepath.Join(dir, "data"), filepath.Join(dir, "log"), 8080)
	service.Configure(config.TorConfig{Enabled: true, Binary: binary})
	if !service.GetStatus()["enabled"].(bool) || service.binary != binary {
		t.Fatalf("configured Tor status = %#v, binary = %q", service.GetStatus(), service.binary)
	}
	service.Configure(config.TorConfig{Enabled: false, Binary: binary})
	select {
	case <-service.reconfigure:
	default:
		t.Fatal("changed Tor configuration did not request an in-process restart")
	}
	if service.GetStatus()["enabled"].(bool) {
		t.Fatal("disabled Tor configuration left the service enabled")
	}
}

func TestTorHealthFeatureReportsMissingConfiguredProvider(t *testing.T) {
	service := NewTorServiceWithPaths(t.TempDir(), t.TempDir(), t.TempDir(), 8080)
	service.Configure(config.TorConfig{Enabled: true, Binary: filepath.Join(t.TempDir(), "missing-tor")})
	feature := service.HealthFeature()
	if feature.Enabled || feature.Running || feature.State != "disabled" || feature.Status != "disabled" || feature.Hostname != "" {
		t.Fatalf("unexpected missing-provider health feature: %+v", feature)
	}
}

func TestTorSupervisorRestartsProcessAfterSettingsChange(t *testing.T) {
	dir := t.TempDir()
	helper := filepath.Join(dir, "tor-helper")
	quotedTestBinary := "'" + strings.ReplaceAll(os.Args[0], "'", "'\\''") + "'"
	script := fmt.Sprintf("#!/bin/sh\nexec %s -test.run=^TestTorSupervisorHelper$ -- \"$@\"\n", quotedTestBinary)
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	countPath := filepath.Join(dir, "starts")
	hostnamePath := filepath.Join(dir, "hostname")
	t.Setenv("TOR_SUPERVISOR_HELPER", "1")
	t.Setenv("TOR_SUPERVISOR_STARTS", countPath)
	t.Setenv("TOR_SUPERVISOR_HOSTNAME", hostnamePath)
	service := NewTorServiceWithPaths(filepath.Join(dir, "config"), filepath.Join(dir, "data"), filepath.Join(dir, "logs"), 8080)
	service.SetBackendHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service.Configure(config.TorConfig{Enabled: true, Binary: helper})
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		service.Run(ctx)
		close(finished)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("Tor supervisor did not stop after cancellation")
		}
	})

	waitForTorStarts(t, countPath, 1)
	service.Configure(config.TorConfig{Enabled: true, Binary: helper, UseNetwork: true})
	waitForTorStarts(t, countPath, 2)
	waitForTorOutbound(t, service)
}

func TestTorSupervisorWaitsForConfigurationAfterBootstrapTimeout(t *testing.T) {
	previousTimeout := torBootstrapTimeout
	torBootstrapTimeout = 25 * time.Millisecond
	defer func() { torBootstrapTimeout = previousTimeout }()
	dir := t.TempDir()
	helper := filepath.Join(dir, "tor-helper")
	quotedTestBinary := "'" + strings.ReplaceAll(os.Args[0], "'", "'\\''") + "'"
	if err := os.WriteFile(helper, []byte(fmt.Sprintf("#!/bin/sh\nexec %s -test.run=^TestTorSupervisorHelper$ -- \"$@\"\n", quotedTestBinary)), 0700); err != nil {
		t.Fatal(err)
	}
	countPath := filepath.Join(dir, "starts")
	t.Setenv("TOR_SUPERVISOR_HELPER", "1")
	t.Setenv("TOR_SUPERVISOR_STARTS", countPath)
	t.Setenv("TOR_SUPERVISOR_BOOTSTRAP", "pending")
	service := NewTorServiceWithPaths(filepath.Join(dir, "config"), filepath.Join(dir, "data"), filepath.Join(dir, "logs"), 8080)
	service.SetBackendHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service.Configure(config.TorConfig{Enabled: true, Binary: helper})
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		service.Run(ctx)
		close(finished)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("Tor supervisor did not stop after cancellation")
		}
	})

	waitForTorStarts(t, countPath, 1)
	time.Sleep(100 * time.Millisecond)
	if contents, err := os.ReadFile(countPath); err != nil || strings.Count(string(contents), "start\n") != 1 {
		t.Fatalf("bootstrap timeout retried without a configuration change: count=%d err=%v", strings.Count(string(contents), "start\n"), err)
	}
	service.Configure(config.TorConfig{Enabled: true, Binary: helper, UseNetwork: true})
	waitForTorStarts(t, countPath, 2)
}

func TestTorSupervisorHelper(t *testing.T) {
	if os.Getenv("TOR_SUPERVISOR_HELPER") != "1" {
		return
	}
	count, err := os.OpenFile(os.Getenv("TOR_SUPERVISOR_STARTS"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		os.Exit(2)
	}
	_, _ = count.WriteString("start\n")
	_ = count.Close()
	torrcPath := ""
	for index, argument := range os.Args {
		if argument == "-f" && index+1 < len(os.Args) {
			torrcPath = os.Args[index+1]
			break
		}
	}
	if torrcPath == "" {
		os.Exit(2)
	}
	torrc, err := os.Open(torrcPath)
	if err != nil {
		os.Exit(2)
	}
	controlPortPath, hostnamePath := "", ""
	scanner := bufio.NewScanner(torrc)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), " ")
		if !ok {
			continue
		}
		decoded, decodeErr := strconv.Unquote(value)
		if decodeErr != nil {
			decoded = value
		}
		switch key {
		case "ControlPortWriteToFile":
			controlPortPath = decoded
		case "HiddenServiceDir":
			hostnamePath = filepath.Join(decoded, "hostname")
		}
	}
	_ = torrc.Close()
	if err := scanner.Err(); err != nil || controlPortPath == "" || hostnamePath == "" {
		os.Exit(2)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	portFile := fmt.Sprintf("PORT=%s\n", listener.Addr().String())
	if err := os.WriteFile(controlPortPath, []byte(portFile), 0600); err != nil {
		os.Exit(2)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go serveTorControlTestDouble(listener, hostnamePath)
	<-signals
	_ = listener.Close()
	os.Exit(0)
}

func serveTorControlTestDouble(listener net.Listener, hostnamePath string) {
	connection, err := listener.Accept()
	if err != nil {
		return
	}
	defer func() { _ = connection.Close() }()
	reader := bufio.NewReader(connection)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(command, "PROTOCOLINFO"):
			_, _ = fmt.Fprint(connection, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"fake\"\r\n250 OK\r\n")
		case command == "AUTHENTICATE":
			_, _ = fmt.Fprint(connection, "250 OK\r\n")
		case strings.HasPrefix(command, "SETEVENTS"):
			_, _ = fmt.Fprint(connection, "650 HS_DESC UPLOADED abc.onion NO_AUTH hsdir descriptor\r\n250 OK\r\n")
		case strings.HasPrefix(command, "SETCONF DisableNetwork=0"):
			if err := os.WriteFile(hostnamePath, []byte("supervisedtoraddress000000000000000000000000000000000000000000000000.onion\n"), 0600); err != nil {
				return
			}
			_, _ = fmt.Fprint(connection, "250 OK\r\n")
		case strings.HasPrefix(command, "GETINFO status/bootstrap-phase"):
			progress := "100"
			if os.Getenv("TOR_SUPERVISOR_BOOTSTRAP") == "pending" {
				progress = "50"
			}
			_, _ = fmt.Fprintf(connection, "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=%s TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n", progress)
		case strings.HasPrefix(command, "GETINFO net/listeners/socks"):
			_, _ = fmt.Fprint(connection, "250-net/listeners/socks=127.0.0.1:43210\r\n250 OK\r\n")
		case strings.HasPrefix(command, "SIGNAL SHUTDOWN"):
			_, _ = fmt.Fprint(connection, "250 OK\r\n")
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		case command == "QUIT":
			_, _ = fmt.Fprint(connection, "250 closing connection\r\n")
			return
		default:
			_, _ = fmt.Fprint(connection, "250 OK\r\n")
		}
	}
}

func waitForTorStarts(t *testing.T, path string, minimum int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		contents, err := os.ReadFile(path)
		if err == nil && strings.Count(string(contents), "start\n") >= minimum {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	contents, _ := os.ReadFile(path)
	t.Fatalf("Tor process starts = %d, want at least %d", strings.Count(string(contents), "start\n"), minimum)
}

func waitForTorOutbound(t *testing.T, service *TorService) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if service.IsEnabled() && service.OutboundEnabled() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("Tor hidden service or SOCKS dialer did not become ready: status=%#v", service.GetStatus())
}

func TestTorService_GetOnionAddress_Empty(t *testing.T) {
	ts := NewTorService(t.TempDir())
	if addr := ts.GetOnionAddress(); addr != "" {
		t.Errorf("GetOnionAddress() = %q, want empty (not started)", addr)
	}
}

func TestTorService_IsEnabled_NotInstalled(t *testing.T) {
	ts := NewTorService(t.TempDir())
	// IsEnabled = enabled && onionAddr != ""
	// Even if tor binary is installed, onionAddr is empty until Start succeeds
	if ts.IsEnabled() {
		t.Error("IsEnabled() should be false when onionAddr is empty")
	}
}

func TestTorService_IsEnabled_SetOnion(t *testing.T) {
	ts := NewTorService(t.TempDir())
	ts.enabled = true
	ts.onionAddr = "abc123.onion"
	if !ts.IsEnabled() {
		t.Error("IsEnabled() should be true when enabled=true and onionAddr set")
	}
}

func TestTorService_GetStatus_NotRunning(t *testing.T) {
	ts := NewTorService(t.TempDir())
	status := ts.GetStatus()

	if _, ok := status["enabled"]; !ok {
		t.Error("GetStatus() missing 'enabled' key")
	}
	if _, ok := status["running"]; !ok {
		t.Error("GetStatus() missing 'running' key")
	}
	if _, ok := status["onion_address"]; !ok {
		t.Error("GetStatus() missing 'onion_address' key")
	}
	if status["running"].(bool) {
		t.Error("running should be false when cmd is nil")
	}
}

func TestTorService_GetStatus_WithOnion(t *testing.T) {
	ts := NewTorService(t.TempDir())
	ts.onionAddr = "test.onion"
	status := ts.GetStatus()
	if status["onion_address"].(string) != "test.onion" {
		t.Errorf("onion_address = %v, want test.onion", status["onion_address"])
	}
}

func TestTorService_StartVanitySearch(t *testing.T) {
	ts := NewTorService(t.TempDir())
	if err := ts.StartVanitySearch("cas", 1); err != nil {
		t.Fatalf("StartVanitySearch: %v", err)
	}
	ts.CancelVanitySearch()
}

func TestTorService_Stop_NilCmd(t *testing.T) {
	ts := NewTorService(t.TempDir())
	// Should not panic when cmd is nil
	if err := ts.Stop(); err != nil {
		t.Errorf("Stop() with nil cmd should not error: %v", err)
	}
}

// TestCreateTorrc_CreatesFile verifies that createTorrc writes a valid torrc file.
func TestCreateTorrc_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	ts := NewTorService(dir)

	// createTorrc writes to ts.torrcPath; its parent must exist first.
	if err := os.MkdirAll(ts.torDataDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := ts.createTorrc(); err != nil {
		t.Fatalf("createTorrc: %v", err)
	}

	data, err := os.ReadFile(ts.torrcPath)
	if err != nil {
		t.Fatalf("reading torrc: %v", err)
	}

	content := string(data)
	if !strings.Contains(content, "HiddenServicePort") {
		t.Error("torrc missing HiddenServicePort directive")
	}
	if !strings.Contains(content, "HiddenServiceDir") {
		t.Error("torrc missing HiddenServiceDir directive")
	}
	if !strings.Contains(content, "DataDirectory") {
		t.Error("torrc missing DataDirectory directive")
	}
	if !strings.Contains(content, ts.torDataDir) {
		t.Errorf("torrc does not reference torDataDir %q", ts.torDataDir)
	}
}

func TestCreateTorrcUsesConfiguredNetworkAndHardening(t *testing.T) {
	dir := t.TempDir()
	service := NewTorServiceWithPaths(filepath.Join(dir, "config"), filepath.Join(dir, "data"), filepath.Join(dir, "logs"), 16450)
	service.Configure(config.TorConfig{Enabled: true, UseNetwork: true})
	if err := service.createTorrc(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(service.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, directive := range []string{
		"ControlPort 127.0.0.1:auto", "ControlPortWriteToFile", "SocksPort 127.0.0.1:auto",
		"SafeLogging 1", "ExitRelay 0", "ExitPolicy reject *:*", "ORPort 0", "DirPort 0",
		"HiddenServiceVersion 3", "HiddenServiceExportCircuitID haproxy", "HiddenServicePort 80 127.0.0.1:16450",
	} {
		if !strings.Contains(string(content), directive) {
			t.Errorf("torrc missing %q", directive)
		}
	}
	if strings.Contains(string(content), "9050") || strings.Contains(string(content), "9051") {
		t.Fatal("torrc uses a default Tor port")
	}
	info, err := os.Stat(service.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("torrc mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestTorBackendRequiresProxyHeaderAndExposesCircuitID(t *testing.T) {
	configDir, dataDir, logDir := t.TempDir(), t.TempDir(), t.TempDir()
	service := NewTorServiceWithPaths(configDir, dataDir, logDir, 8080)
	requestSeen := make(chan uint32, 1)
	service.SetBackendHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := TorCircuitID(r.Context()); ok {
			requestSeen <- id
		} else {
			requestSeen <- 0
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := service.startBackend(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.stopBackend)
	address := service.backend.Addr().String()
	if service.backendPort == 8080 {
		t.Fatal("Tor backend reused the clearnet listener port")
	}
	if service.backendPort < 64000 || service.backendPort > 64999 {
		t.Fatalf("Tor backend port = %d, want 64000-64999", service.backendPort)
	}
	if err := service.createTorrc(); err != nil {
		t.Fatal(err)
	}
	torrc, err := os.ReadFile(service.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(torrc), "HiddenServicePort 80 127.0.0.1:"+strconv.Itoa(service.backendPort)) {
		t.Fatalf("torrc does not target the dedicated backend port %d", service.backendPort)
	}

	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("PROXY TCP6 2001:db8:dead:beef::1234 ::1 1234 80\r\nGET / HTTP/1.1\r\nHost: onion\r\nConnection: close\r\n\r\n"))
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read proxied response: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("proxied status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	select {
	case id := <-requestSeen:
		if id != 0x1234 {
			t.Fatalf("circuit ID = %#x, want %#x", id, uint32(0x1234))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not receive the Tor request")
	}

	conn, err = net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: onion\r\nConnection: close\r\n\r\n"))
	response, err = http.ReadResponse(bufio.NewReader(conn), nil)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read missing-PROXY rejection: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		t.Fatalf("missing PROXY header unexpectedly received HTTP status %d", response.StatusCode)
	}

	conn, err = net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("PROXY TCP6 2001:db8:dead:beef::1234 ::1 1234 80\r\nGET / HTTP/1.1\r\nHost: onion\r\nConnection: close\r\n\r\n"))
	response, err = http.ReadResponse(bufio.NewReader(conn), nil)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("backend stopped after rejecting a connection without PROXY header: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("post-rejection status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
}

func TestTorCircuitIDRejectsNonIPv6Addresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1:1234", "not-an-address", "[::1]"} {
		if id, ok := torCircuitIDFromRemoteAddr(address); ok {
			t.Fatalf("torCircuitIDFromRemoteAddr(%q) = %d, %t", address, id, ok)
		}
	}
}

func TestShouldUseTorRespectsServerAndUserPreferences(t *testing.T) {
	for _, test := range []struct {
		name       string
		settings   config.TorConfig
		preference *bool
		want       bool
	}{
		{name: "server disabled inherited", settings: config.TorConfig{UseNetwork: false, AllowUserPreference: true}, want: false},
		{name: "server enabled inherited", settings: config.TorConfig{UseNetwork: true, AllowUserPreference: true}, want: true},
		{name: "user enables", settings: config.TorConfig{AllowUserPreference: true}, preference: torBoolPointer(true), want: true},
		{name: "user disables", settings: config.TorConfig{UseNetwork: true, AllowUserPreference: true}, preference: torBoolPointer(false), want: false},
		{name: "user override forbidden", settings: config.TorConfig{AllowUserPreference: false}, preference: torBoolPointer(true), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ShouldUseTor(test.settings, test.preference); got != test.want {
				t.Fatalf("ShouldUseTor() = %t, want %t", got, test.want)
			}
		})
	}
}

type recordingTorDialer struct {
	calls int
}

func (d *recordingTorDialer) Dial(string, string) (net.Conn, error) {
	return nil, fmt.Errorf("unexpected non-context dial")
}

func (d *recordingTorDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls++
	return nil, fmt.Errorf("Tor dial selected")
}

func TestOutboundHTTPClientSelectsTorDynamically(t *testing.T) {
	service := NewTorService(t.TempDir())
	service.Configure(config.TorConfig{UseNetwork: true, AllowUserPreference: true})
	dialer := &recordingTorDialer{}
	service.mu.Lock()
	service.dialer = dialer
	service.mu.Unlock()

	client := service.NewOutboundHTTPClient(time.Second, nil)
	transport := client.Transport.(*http.Transport)
	_, err := transport.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil || err.Error() != "Tor dial selected" || dialer.calls != 1 {
		t.Fatalf("default Tor dial = err %v, calls %d", err, dialer.calls)
	}

	preference := false
	client = service.NewOutboundHTTPClient(time.Second, &preference)
	transport = client.Transport.(*http.Transport)
	_, _ = transport.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if dialer.calls != 1 {
		t.Fatalf("explicit direct preference used Tor dialer %d times", dialer.calls)
	}
}

func torBoolPointer(value bool) *bool { return &value }

func TestCreateTorrcDisablesSOCKSWhenOutboundIsUnavailable(t *testing.T) {
	service := NewTorServiceWithPaths(t.TempDir(), t.TempDir(), t.TempDir(), 16450)
	service.Configure(config.TorConfig{Enabled: true, UseNetwork: false, AllowUserPreference: false})
	if err := service.createTorrc(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(service.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "SocksPort 0") {
		t.Fatal("torrc did not disable SOCKS when outbound Tor is disabled")
	}
}

func TestTorServiceUsesConfiguredPathsAndBackendPort(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir, logDir := filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs")
	ts := NewTorServiceWithPaths(configDir, dataDir, logDir, 16450)
	if err := ts.createTorrc(); err != nil {
		t.Fatal(err)
	}
	if ts.torrcPath != filepath.Join(configDir, "tor", "torrc") {
		t.Errorf("torrc path=%q", ts.torrcPath)
	}
	data, err := os.ReadFile(ts.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{
		"DataDirectory " + torPath(filepath.Join(dataDir, "tor")),
		"HiddenServiceDir " + torPath(filepath.Join(dataDir, "tor", "site")),
		"HiddenServicePort 80 127.0.0.1:16450",
		"Log notice file " + torPath(filepath.Join(logDir, "tor.log")),
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("torrc missing %q: %s", expected, text)
		}
	}
	info, err := os.Stat(ts.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("torrc permissions=%04o, want 0600", info.Mode().Perm())
	}
}

// TestCreateTorrc_Overwrite verifies that a second createTorrc call overwrites the file cleanly.
func TestCreateTorrc_Overwrite(t *testing.T) {
	dir := t.TempDir()
	ts := NewTorService(dir)

	if err := os.MkdirAll(ts.torDataDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := ts.createTorrc(); err != nil {
		t.Fatalf("createTorrc first call: %v", err)
	}
	if err := ts.createTorrc(); err != nil {
		t.Fatalf("createTorrc second call: %v", err)
	}

	// File must still be readable and contain expected content.
	data, err := os.ReadFile(ts.torrcPath)
	if err != nil {
		t.Fatalf("reading torrc after overwrite: %v", err)
	}
	if !strings.Contains(string(data), "HiddenServicePort") {
		t.Error("torrc after overwrite missing HiddenServicePort")
	}
}

// TestCreateTorrc_MissingDir verifies that createTorrc creates its private parent directory.
func TestCreateTorrc_MissingDir(t *testing.T) {
	dir := t.TempDir()
	ts := NewTorService(dir)
	if err := ts.createTorrc(); err != nil {
		t.Fatalf("createTorrc should create its parent directory: %v", err)
	}
	info, err := os.Stat(filepath.Dir(ts.torrcPath))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Errorf("Tor config directory permissions=%04o, want 0700", info.Mode().Perm())
	}
}

// TestWaitForOnionAddress_ReadsHostnameFile verifies that waitForOnionAddress
// sets onionAddr from a pre-existing hostname file without sleeping.
func TestWaitForOnionAddress_ReadsHostnameFile(t *testing.T) {
	dir := t.TempDir()
	ts := NewTorService(dir)

	// Create the site directory and hostname file that Tor would produce.
	hsDir := ts.siteDir
	if err := os.MkdirAll(hsDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	expectedOnion := strings.Repeat("a", 56) + ".onion\n"
	hostnameFile := filepath.Join(hsDir, "hostname")
	if err := os.WriteFile(hostnameFile, []byte(expectedOnion), 0600); err != nil {
		t.Fatalf("WriteFile hostname: %v", err)
	}

	if err := ts.waitForOnionAddress(); err != nil {
		t.Fatalf("waitForOnionAddress: %v", err)
	}

	if ts.GetOnionAddress() != strings.TrimSpace(expectedOnion) {
		t.Errorf("onionAddr=%q, want trimmed v3 hostname", ts.GetOnionAddress())
	}
}

func TestWaitForOnionAddressFindsLateHostnameWithinTimeout(t *testing.T) {
	ts := NewTorService(t.TempDir())
	expected := strings.Repeat("b", 56) + ".onion"
	if err := os.MkdirAll(ts.siteDir, 0700); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		if err := os.WriteFile(filepath.Join(ts.siteDir, "hostname"), []byte(expected), 0600); err != nil {
			t.Errorf("write delayed hostname: %v", err)
		}
	}()
	if got := ts.WaitForOnionAddress(time.Second); got != expected {
		t.Fatalf("WaitForOnionAddress() = %q, want %q", got, expected)
	}
}

func TestTorHealthFeatureLifecycleContract(t *testing.T) {
	tests := []struct {
		name         string
		service      *TorService
		wantEnabled  bool
		wantRunning  bool
		wantState    string
		wantStatus   string
		wantHostname string
	}{
		{name: "disabled", service: &TorService{}, wantState: "disabled", wantStatus: "disabled"},
		{name: "unavailable", service: &TorService{enabled: true}, wantEnabled: true, wantState: "error", wantStatus: "unavailable"},
		{name: "building", service: runningTorForTest(t, false), wantEnabled: true, wantRunning: true, wantState: "building", wantStatus: "starting"},
		{name: "healthy", service: runningTorForTest(t, true), wantEnabled: true, wantRunning: true, wantState: "running", wantStatus: "healthy", wantHostname: strings.Repeat("a", 56) + ".onion"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			feature := test.service.HealthFeature()
			if feature.Enabled != test.wantEnabled || feature.Running != test.wantRunning || feature.State != test.wantState || feature.Status != test.wantStatus || feature.Hostname != test.wantHostname {
				t.Fatalf("feature=%+v", feature)
			}
			encoded, err := json.Marshal(feature)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), test.service.dataDir) && test.service.dataDir != "" {
				t.Fatalf("public Tor health leaked a private path: %s", encoded)
			}
		})
	}
}

func runningTorForTest(t *testing.T, healthy bool) *TorService {
	t.Helper()
	service := &TorService{enabled: true, dataDir: t.TempDir()}
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep process: %v", err)
	}
	service.cmd = cmd
	if healthy {
		service.onionAddr = strings.Repeat("a", 56) + ".onion"
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return service
}

// TestTorService_Stop_NilProcess verifies Stop returns nil when cmd.Process is nil.
func TestTorService_Stop_NilProcess(t *testing.T) {
	ts := NewTorService(t.TempDir())
	// cmd is set but Process is nil (process never actually started)
	ts.cmd = &exec.Cmd{}
	if err := ts.Stop(); err != nil {
		t.Errorf("Stop() with nil cmd.Process should not error: %v", err)
	}
}

// TestTorService_NewTorService_TorNotInstalled verifies enabled=false when tor is absent.
func TestTorService_NewTorService_Paths(t *testing.T) {
	dir := t.TempDir()
	ts := NewTorService(dir)
	expectedTorData := filepath.Join(dir, "tor")
	if ts.torDataDir != expectedTorData {
		t.Errorf("torDataDir = %q, want %q", ts.torDataDir, expectedTorData)
	}
	expectedTorrc := filepath.Join(dir, "tor", "torrc")
	if ts.torrcPath != expectedTorrc {
		t.Errorf("torrcPath = %q, want %q", ts.torrcPath, expectedTorrc)
	}
}

// TestGetStatus_WithOnionAndEnabled verifies that GetStatus reflects a running configured service.
func TestGetStatus_WithOnionAndEnabled(t *testing.T) {
	ts := NewTorService(t.TempDir())
	ts.enabled = true
	ts.onionAddr = "xyz987.onion"

	status := ts.GetStatus()

	if status["enabled"].(bool) != true {
		t.Error("GetStatus enabled should be true")
	}
	if status["onion_address"].(string) != "xyz987.onion" {
		t.Errorf("onion_address = %v, want xyz987.onion", status["onion_address"])
	}
	if status["running"].(bool) {
		t.Error("running should be false (cmd is nil)")
	}
}

// TestTorService_Start_NotEnabled verifies that Start returns nil immediately when Tor is not enabled.
func TestTorService_Start_NotEnabled(t *testing.T) {
	ts := NewTorService(t.TempDir())
	ts.enabled = false // force disabled regardless of whether tor binary is installed
	if err := ts.Start(); err != nil {
		t.Errorf("Start() with enabled=false should return nil, got: %v", err)
	}
}

// TestTorService_GetStatus_WithPID verifies that GetStatus includes "pid" when cmd.Process is set.
func TestTorService_GetStatus_WithPID(t *testing.T) {
	ts := NewTorService(t.TempDir())

	// Start a real subprocess so cmd.Process.Pid is valid.
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep process: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	ts.cmd = cmd

	status := ts.GetStatus()

	if !status["running"].(bool) {
		t.Error("running should be true when cmd.Process is set")
	}
	pid, ok := status["pid"]
	if !ok {
		t.Fatal("GetStatus() missing 'pid' key when process is running")
	}
	if pid.(int) <= 0 {
		t.Errorf("pid = %v, want > 0", pid)
	}
}

func TestTorService_GetStatusAfterProcessExit(t *testing.T) {
	ts := NewTorService(t.TempDir())
	ts.enabled = true
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start shell process: %v", err)
	}
	done := make(chan struct{})
	ts.cmd = cmd
	ts.done = done
	go func() {
		err := cmd.Wait()
		ts.mu.Lock()
		ts.processErr = err
		close(done)
		ts.mu.Unlock()
	}()
	<-done
	status := ts.GetStatus()
	if status["running"].(bool) {
		t.Fatal("running is true after Tor process exit")
	}
	if status["state"] != "error" {
		t.Fatalf("state=%v, want error after process exit", status["state"])
	}
}

// TestTorService_Stop_RunningProcess verifies Stop gracefully terminates a real subprocess.
func TestTorService_Stop_RunningProcess(t *testing.T) {
	ts := NewTorService(t.TempDir())

	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep process: %v", err)
	}

	ts.cmd = cmd

	if err := ts.Stop(); err != nil {
		t.Errorf("Stop() with running process returned error: %v", err)
	}
}

// TestTorService_Start_MkdirAllFails verifies that Start returns an error when the
// tor data directory cannot be created (parent path is a file).
func TestTorService_Start_MkdirAllFails(t *testing.T) {
	base := t.TempDir()
	// Create a file named "tor" so MkdirAll(torDataDir) fails.
	blocker := filepath.Join(base, "tor")
	if err := os.WriteFile(blocker, []byte("block"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ts := NewTorService(base)
	ts.enabled = true // force enabled so Start doesn't return early

	err := ts.Start()
	if err == nil {
		t.Error("Start should return error when torDataDir cannot be created")
	}
}

// TestTorService_Start_CreateTorrcFails verifies that Start returns an error when
// createTorrc fails (torrcPath parent is unwritable).
func TestTorService_Start_CreateTorrcFails(t *testing.T) {
	base := t.TempDir()
	ts := NewTorService(base)
	ts.enabled = true

	// Create the tor directory (so MkdirAll succeeds) but make it read-only
	// so WriteFile inside createTorrc fails.
	torDir := filepath.Join(base, "tor")
	if err := os.MkdirAll(torDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(torDir, 0500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(torDir, 0755); err != nil {
			t.Errorf("restore Tor directory permissions: %v", err)
		}
	})

	err := ts.Start()
	if err == nil {
		t.Error("Start should return error when createTorrc fails")
	}
}
