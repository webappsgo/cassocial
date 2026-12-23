package server

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestPublicIPGoneSourcesWarnOncePerDay(t *testing.T) {
	publicIPWarningState.Lock()
	previousWarnings := publicIPWarningState.dayBySource
	publicIPWarningState.dayBySource = make(map[string]string)
	publicIPWarningState.Unlock()
	t.Cleanup(func() {
		publicIPWarningState.Lock()
		publicIPWarningState.dayBySource = previousWarnings
		publicIPWarningState.Unlock()
	})
	logger := &sourceWarningLog{}
	for range 2 {
		warnGonePublicIPSource(logger, "public_ip_ip_example_address", "https://ip.example/address", http.StatusGone)
	}
	if len(logger.messages) != 1 || logger.messages[0] != "Data source public_ip_ip_example_address is gone: HTTP 410 for https://ip.example/address" {
		t.Fatalf("public-IP gone warnings = %q", logger.messages)
	}
}

func TestPublicIPGoneSourceIsPersistedSkippedAndReportedByHealth(t *testing.T) {
	previousSources := ipLookupServices
	previousClient := publicIPHTTPClient
	endpointRequests := 0
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		endpointRequests++
		http.Error(w, "gone", http.StatusGone)
	}))
	ipLookupServices = []string{endpoint.URL}
	publicIPHTTPClient = func(string) *http.Client { return endpoint.Client() }
	t.Cleanup(func() {
		ipLookupServices = previousSources
		publicIPHTTPClient = previousClient
		endpoint.Close()
	})
	dataDir := t.TempDir()
	logger := &sourceWarningLog{}
	_, _ = discoverPublicIPsWithLogger(dataDir, logger)
	if endpointRequests != 1 {
		t.Fatalf("endpoint requests after first discovery = %d, want 1", endpointRequests)
	}
	_, _ = discoverPublicIPsWithLogger(dataDir, logger)
	if endpointRequests != 1 {
		t.Fatalf("endpoint requests after second discovery = %d, want 1", endpointRequests)
	}
	sourceID := "public_ip_" + publicIPSourceID(endpoint.URL)
	if health := remoteSourceHealthChecks(dataDir); health[sourceID] != "error" {
		t.Fatalf("public-IP health = %#v, want %s=error", health, sourceID)
	}
	statusServer := &Server{
		config:      &config.Config{DataDir: dataDir},
		healthProbe: &HealthProbe{checks: HealthChecks{"database": "ok", "disk": "ok", "scheduler": "ok", "cache": "ok"}},
		startTime:   time.Now(),
	}
	if health := statusServer.getHealthStatus(); health.Checks[sourceID] != "error" || health.Status != "degraded" {
		t.Fatalf("server health = %#v, want degraded with %s=error", health, sourceID)
	}
	statusPath, err := remoteSourceStatusPath(dataDir, sourceID)
	if err != nil {
		t.Fatalf("resolve gone status path: %v", err)
	}
	if _, err := os.Stat(statusPath); err != nil {
		t.Fatalf("gone status marker was not persisted: %v", err)
	}
	if len(logger.messages) != 1 {
		t.Fatalf("gone-source warnings = %q, want one", logger.messages)
	}
}

func TestFetchPublicIPRequiresSuccessfulBarePublicAddress(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		valid  bool
	}{
		{name: "public IPv4", status: http.StatusOK, body: "8.8.8.8\n", valid: true},
		{name: "non-200", status: http.StatusForbidden, body: "8.8.8.8"},
		{name: "gone source", status: http.StatusGone, body: ""},
		{name: "private address", status: http.StatusOK, body: "192.168.1.1"},
		{name: "not a bare address", status: http.StatusOK, body: "Your address is 8.8.8.8"},
		{name: "oversized response", status: http.StatusOK, body: "8.8.8.8" + string(make([]byte, 70))},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.UserAgent() != "cassocial/public-ip" {
					t.Errorf("User-Agent = %q, want cassocial/public-ip", request.UserAgent())
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer endpoint.Close()
			previousClient := publicIPHTTPClient
			publicIPHTTPClient = func(string) *http.Client { return endpoint.Client() }
			t.Cleanup(func() { publicIPHTTPClient = previousClient })
			ip, err := fetchPublicIP(endpoint.URL, "tcp4")
			if test.valid {
				if err != nil || !ip.Equal(net.ParseIP("8.8.8.8")) {
					t.Fatalf("fetchPublicIP() = %v, %v; want 8.8.8.8", ip, err)
				}
			} else if err == nil {
				t.Fatalf("fetchPublicIP() = %v, nil; want rejection", ip)
			} else if test.status == http.StatusGone {
				var statusError interface{ StatusCode() int }
				if !errors.As(err, &statusError) || statusError.StatusCode() != http.StatusGone {
					t.Fatalf("fetchPublicIP() error = %v, want gone status", err)
				}
			}
		})
	}
}

func TestDiscoveredPublicIPValidation(t *testing.T) {
	for _, value := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		address, err := netip.ParseAddr(value)
		if err != nil || !isPublicIP(address) {
			t.Errorf("isPublicIP(%q) = false, %v", value, err)
		}
	}
	for _, value := range []string{"192.168.1.1", "127.0.0.1", "100.64.0.1", "100.127.255.254", "169.254.1.1", "::1", "fe80::1", "fc00::1"} {
		address, err := netip.ParseAddr(value)
		if err != nil || isPublicIP(address) {
			t.Errorf("isPublicIP(%q) = true, %v; want rejection", value, err)
		}
	}
}
