package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestHandleStatusHealthAndListenerCases(t *testing.T) {
	if code := handleStatus(nil, ""); code != 1 {
		t.Fatalf("handleStatus(nil) = %d, want 1", code)
	}

	for _, test := range []struct {
		name       string
		status     int
		portPair   bool
		sslEnabled bool
		wantCode   int
	}{
		{name: "healthy", status: http.StatusOK},
		{name: "healthy dual-port", status: http.StatusOK, portPair: true},
		{name: "unhealthy response", status: http.StatusServiceUnavailable, wantCode: 1},
		{name: "TLS listener mismatch", status: http.StatusOK, sslEnabled: true, wantCode: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/server/healthz" {
					t.Errorf("health path = %q", r.URL.Path)
				}
				w.WriteHeader(test.status)
			}))
			defer server.Close()
			_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.Server.Address = "127.0.0.1"
			cfg.Server.Port = port
			cfg.Server.PortPair = test.portPair
			cfg.Server.HTTPSPort = port + 1
			cfg.Server.SSL.Enabled = test.sslEnabled
			if code := handleStatus(cfg, ""); code != test.wantCode {
				t.Errorf("handleStatus() = %d, want %d", code, test.wantCode)
			}
		})
	}

	cfg := &config.Config{}
	cfg.Server.Address = "127.0.0.1"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Port = closedPort
	if code := handleStatus(cfg, ""); code != 1 {
		t.Errorf("handleStatus() with closed listener = %d, want 1", code)
	}
}

func TestHandleStatusPIDFileCases(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = port

	pidFile := filepath.Join(t.TempDir(), "cassocial.pid")
	for _, test := range []struct {
		name  string
		value string
		want  int
	}{
		{name: "invalid PID", value: "not-a-pid", want: 1},
		{name: "stopped process", value: "99999999", want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(pidFile, []byte(test.value), 0600); err != nil {
				t.Fatal(err)
			}
			if code := handleStatus(cfg, pidFile); code != test.want {
				t.Errorf("handleStatus() = %d, want %d", code, test.want)
			}
		})
	}
}
