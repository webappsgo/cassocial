package server

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartDedicatedI2PWithSAMBridge(t *testing.T) {
	root := newI2PTestDir(t)
	keyBytes := make([]byte, 391)
	keyBytes[385], keyBytes[386] = 0, 4
	privateKey := i2pBase64.EncodeToString(keyBytes)
	commands := make(chan string, 8)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close mock SAM listener: %v", err)
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveMockSAM(conn, filepath.Join(root, "data", "i2p", "site", "site-keys.dat"), privateKey, commands)
		}
	}()

	cfg := DefaultI2PConfig()
	cfg.Enabled = true
	cfg.Binary = filepath.Join(root, "missing-i2pd")
	cfg.SAMAddress = listener.Addr().String()
	service, err := startDedicatedI2P(context.Background(), cfg, filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.ToLower(r.Header.Get("X-I2P-Test")), "secret") {
			t.Error("I2P test header was not stripped")
		}
		_, _ = w.Write([]byte("I2P backend reached"))
	}))
	if err != nil {
		t.Fatalf("start I2P service: %v", err)
	}
	t.Cleanup(func() { _ = service.Close() })
	if service.provider != i2pProviderSAM {
		t.Fatalf("provider = %v, want SAM", service.provider)
	}
	if !strings.HasSuffix(service.Address(), ".b32.i2p") {
		t.Fatalf("invalid eepsite address %q", service.Address())
	}
	keyPath := filepath.Join(root, "data", "i2p", "site", "site-keys.dat")
	key, err := os.ReadFile(keyPath)
	if err != nil || strings.TrimSpace(string(key)) != privateKey {
		t.Fatalf("persisted destination key: %q, %v", key, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("destination-key mode = %o, want 600", info.Mode().Perm())
	}
	request, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", service.backendPort), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-I2P-Test", "secret-synthetic-value")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request I2P backend: %v", err)
	}
	t.Cleanup(func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close I2P backend response: %v", err)
		}
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("backend status = %d, want 200", response.StatusCode)
	}
	if got := <-commands; !strings.HasPrefix(got, "DEST GENERATE ") {
		t.Fatalf("first SAM operation = %q, want destination generation", got)
	}
	if got := <-commands; !strings.HasPrefix(got, "SESSION CREATE ") {
		t.Fatalf("second SAM operation = %q, want session creation", got)
	}
	if got := <-commands; !strings.HasPrefix(got, "STREAM FORWARD ") || !strings.Contains(got, "SILENT=true") {
		t.Fatalf("third SAM operation = %q, want separate silent stream forward", got)
	}
}

func TestI2PManagerWaitForAddressFindsLateAddress(t *testing.T) {
	manager := &I2PManager{state: "building"}
	expected := strings.Repeat("a", 52) + ".b32.i2p"
	go func() {
		time.Sleep(50 * time.Millisecond)
		manager.mu.Lock()
		manager.state = "running"
		manager.address = expected
		manager.mu.Unlock()
	}()
	if got := manager.WaitForAddress(time.Second); got != expected {
		t.Fatalf("WaitForAddress() = %q, want %q", got, expected)
	}
}

func TestSAMSessionCreationStopsOnContextCancellation(t *testing.T) {
	root := newI2PTestDir(t)
	keyBytes := make([]byte, 391)
	keyBytes[385], keyBytes[386] = 0, 4
	privateKey := i2pBase64.EncodeToString(keyBytes)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close mock SAM listener: %v", err)
		}
	})
	sessionStarted := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "HELLO "):
						_, _ = fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3")
					case strings.HasPrefix(line, "DEST GENERATE "):
						_, _ = fmt.Fprintln(conn, "DEST REPLY PUB=fixture PRIV="+privateKey)
					case strings.HasPrefix(line, "SESSION CREATE "):
						close(sessionStarted)
						_, _ = reader.ReadString('\n')
						return
					}
				}
			}()
		}
	}()

	cfg := DefaultI2PConfig()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := &I2PService{backendPort: 64000}
	result := make(chan error, 1)
	go func() {
		_, err := startSAMEepsite(ctx, cfg, listener.Addr().String(), filepath.Join(root, "site-keys.dat"), service)
		result <- err
	}()
	select {
	case <-sessionStarted:
	case <-time.After(time.Second):
		t.Fatal("SAM session creation did not start")
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("canceled SAM session succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("SAM session did not stop after context cancellation")
	}
}

func TestI2PHealthFeatureLifecycleContract(t *testing.T) {
	cases := []struct {
		name, state, provider, wantStatus string
		enabled, wantEnabled, wantRunning bool
	}{
		{name: "disabled", state: "disabled", provider: "none", wantStatus: "disabled"},
		{name: "no provider", state: "no_provider", provider: "none", enabled: true, wantStatus: "disabled"},
		{name: "starting", state: "starting", provider: "i2pd", enabled: true, wantEnabled: true, wantStatus: "starting"},
		{name: "building", state: "building", provider: "sam", enabled: true, wantEnabled: true, wantStatus: "starting"},
		{name: "running", state: "running", provider: "i2pd", enabled: true, wantEnabled: true, wantRunning: true, wantStatus: "healthy"},
		{name: "error", state: "error", provider: "sam", enabled: true, wantEnabled: true, wantStatus: "unavailable"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manager := &I2PManager{config: I2PConfig{Enabled: test.enabled}, state: test.state, provider: test.provider}
			feature := manager.HealthFeature()
			if feature["status"] != test.wantStatus || feature["enabled"] != test.wantEnabled || feature["running"] != test.wantRunning {
				t.Fatalf("health feature = %#v; want status=%q enabled=%t running=%t", feature, test.wantStatus, test.wantEnabled, test.wantRunning)
			}
			if !test.wantEnabled && (feature["hostname"] != "" || feature["provider"] != "none") {
				t.Fatalf("disabled feature leaked details: %#v", feature)
			}
		})
	}
}

func serveMockSAM(conn net.Conn, keyPath, privateKey string, commands chan<- string) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	writeLine := func(line string) { _, _ = fmt.Fprintln(conn, line) }
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		if strings.HasPrefix(command, "HELLO ") {
			writeLine("HELLO REPLY RESULT=OK VERSION=3.3")
			continue
		}
		commands <- command
		switch {
		case strings.HasPrefix(command, "DEST GENERATE "):
			writeLine("DEST REPLY PUB=fixture PRIV=" + privateKey)
		case strings.HasPrefix(command, "SESSION CREATE "):
			if _, err := os.Stat(keyPath); err != nil {
				writeLine("SESSION STATUS RESULT=I2P_ERROR MESSAGE=key missing before session")
			} else {
				writeLine("SESSION STATUS RESULT=OK")
			}
		case strings.HasPrefix(command, "STREAM FORWARD "):
			writeLine("STREAM STATUS RESULT=OK")
		default:
			writeLine("STREAM STATUS RESULT=I2P_ERROR")
		}
	}
}

func newI2PTestDir(t *testing.T) string {
	t.Helper()
	orgDir := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(orgDir, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(orgDir, "cassocial-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
