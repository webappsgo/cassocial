package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestParseBlocklistIPDomainAndCompressedInput(t *testing.T) {
	entries, skipped, err := ParseBlocklist(strings.NewReader("# comment\n203.0.113.8/32\ninvalid\n2001:db8::1 # test\n"), "sample", "ip")
	if err != nil || len(entries) != 2 || skipped != 1 {
		t.Fatalf("ParseBlocklist IP entries=%#v skipped=%d err=%v", entries, skipped, err)
	}
	domains, skipped, err := ParseBlocklist(strings.NewReader("example.com\n*.bücher.example\n*.co.uk\n"), "domains", "domain")
	if err != nil || len(domains) != 2 || skipped != 1 || domains[1].Domain != "*.xn--bcher-kva.example" {
		t.Fatalf("ParseBlocklist domains=%#v skipped=%d err=%v", domains, skipped, err)
	}
	if _, _, err := ParseBlocklist(strings.NewReader("bad"), "empty", "ip"); err == nil {
		t.Fatal("accepted a source with no valid entries")
	}
}

func TestParseFireHOLBlocklistRejectsTrailingFieldsAndIPv6(t *testing.T) {
	entries, skipped, err := ParseBlocklist(strings.NewReader("# source comment\n198.51.100.4\n203.0.113.7 extra\n192.0.2.8 # inline comment\n2001:db8::1\n;not a FireHOL comment\n"), "firehol_level1", "ip")
	if err != nil || len(entries) != 1 || skipped != 4 {
		t.Fatalf("ParseBlocklist FireHOL entries=%#v skipped=%d err=%v", entries, skipped, err)
	}
}

func TestBlocklistLookupProtectsPrivateNetworksAndMatchesDomains(t *testing.T) {
	lookup := NewBlocklistLookup()
	if err := lookup.Load([]BlocklistEntry{
		{Source: "firehol_level1", Prefix: netip.MustParsePrefix("198.51.100.0/24")},
		{Source: "firehol_level1", Prefix: netip.MustParsePrefix("10.0.0.0/8")},
		{Source: "domains", Domain: "example.com"},
		{Source: "domains", Domain: "*.bad.example"},
	}); err != nil {
		t.Fatal(err)
	}
	if source, ok := lookup.MatchedList(netip.MustParseAddr("198.51.100.40")); !ok || source != "firehol_level1" {
		t.Fatalf("IP match source=%q ok=%v", source, ok)
	}
	if lookup.Contains(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("private range must be protected from blocklist entries")
	}
	for value, want := range map[string]bool{"https://example.com/path": true, "https://x.bad.example:443/": true, "badexample.com": false, "https://bad.example/path": false} {
		_, got := lookup.MatchedDomain(value)
		if got != want {
			t.Errorf("MatchedDomain(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestBlocklistMiddlewareChecksSubmittedDomainsAndHonorsAllowlist(t *testing.T) {
	lookup := NewBlocklistLookup()
	if err := lookup.Load([]BlocklistEntry{{Source: "domains", Domain: "malware.example"}}); err != nil {
		t.Fatal(err)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(http.StatusNoContent) })
	middleware := BlocklistMiddleware(lookup, config.BlocklistConfig{Enabled: true, Action: "reject"}, nil)(next)
	request := httptest.NewRequest(http.MethodPost, "/profile", strings.NewReader(`{"url":"https://malware.example/path"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("blocked form status=%d nextCalled=%v", response.Code, called)
	}
	called = false
	request = httptest.NewRequest(http.MethodPost, "/profile", strings.NewReader(`{"email":"user@malware.example"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("blocked email status=%d nextCalled=%v", response.Code, called)
	}
	called = false
	request = httptest.NewRequest(http.MethodPost, "/profile", strings.NewReader(strings.Repeat("x", blocklistMaxBodyBytes+1)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("oversized body status=%d nextCalled=%v", response.Code, called)
	}
	called = false
	request = httptest.NewRequest(http.MethodGet, "/", nil).WithContext(WithAllowlisted(context.Background()))
	response = httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("allowlisted request status=%d nextCalled=%v", response.Code, called)
	}
}

type blocklistRoundTripper func(*http.Request) (*http.Response, error)

func (fn blocklistRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

type blocklistWarningLog struct {
	messages []string
}

func (logger *blocklistWarningLog) LogWarn(_, message string) {
	logger.messages = append(logger.messages, message)
}

func TestBlocklistGoneSourceRetainsLastGoodCopyAndWarnsOncePerDay(t *testing.T) {
	dir := t.TempDir()
	enabled := true
	cfg := config.BlocklistConfig{Enabled: true, ExtraSources: []config.BlocklistSourceConfig{{ID: "test_ip", Type: "ip", URL: "https://lists.example/test.txt", Enabled: &enabled}}}
	service := NewBlocklistService(cfg, dir, nil)
	logger := &blocklistWarningLog{}
	service.SetLogger(logger)
	service.client = &http.Client{Transport: blocklistRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() == "https://lists.example/test.txt" {
			return &http.Response{StatusCode: http.StatusGone, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: request}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("198.51.100.8\n")), Header: make(http.Header), Request: request}, nil
	})}
	if err := os.MkdirAll(filepath.Join(dir, "security", "blocklists"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "security", "blocklists", "test_ip.txt"), []byte("203.0.113.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "security", "blocklists", "test_ip.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := service.Update(context.Background()); err == nil {
			t.Fatal("gone source update unexpectedly succeeded")
		}
	}
	if !service.Lookup().Contains(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("gone source discarded the last good list")
	}
	if got := service.HealthChecks()["blocklist_test_ip"]; got != "degraded" {
		t.Fatalf("gone source health=%q, want degraded", got)
	}
	if len(logger.messages) != 1 || !strings.Contains(logger.messages[0], "Data source test_ip is gone: HTTP 410 for https://lists.example/test.txt") {
		t.Fatalf("gone-source warnings=%q", logger.messages)
	}
}

func TestBlocklistServiceUpdateRetainsLastGoodSource(t *testing.T) {
	dir := t.TempDir()
	extraEnabled := true
	cfg := config.BlocklistConfig{Enabled: true, AutoUpdate: true, Action: "reject", ExtraSources: []config.BlocklistSourceConfig{{ID: "test_ip", Type: "ip", URL: "https://lists.example/test.txt", Enabled: &extraEnabled}}}
	service := NewBlocklistService(cfg, dir, nil)
	bodies := map[string]string{
		builtinBlocklistURL:              "198.51.100.8\n",
		"https://lists.example/test.txt": "203.0.113.9\n",
	}
	service.client = &http.Client{Transport: blocklistRoundTripper(func(request *http.Request) (*http.Response, error) {
		body, ok := bodies[request.URL.String()]
		if !ok {
			return nil, io.EOF
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: request}, nil
	})}
	if err := service.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !service.Lookup().Contains(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("initial source rules were not loaded")
	}
	listDir := filepath.Join(dir, "security", "blocklists")
	var originalTimestamp []byte
	for _, id := range []string{builtinBlocklistID, "test_ip"} {
		path := filepath.Join(listDir, id+".last_updated")
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			t.Fatalf("source %s has no persisted last-updated timestamp: %q, %v", id, data, err)
		}
		if id == "test_ip" {
			originalTimestamp = data
		}
	}
	if _, err := os.Stat(filepath.Join(listDir, ".last_updated")); !os.IsNotExist(err) {
		t.Fatalf("unexpected directory-level timestamp: %v", err)
	}
	updated := time.Now().UTC()
	bodies["https://lists.example/test.txt"] = "not-an-ip\n"
	if err := service.Update(context.Background()); err == nil {
		t.Fatal("invalid update unexpectedly succeeded")
	}
	if !service.Lookup().Contains(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("failed update discarded the last good list")
	}
	retainedTimestamp, err := os.ReadFile(filepath.Join(listDir, "test_ip.last_updated"))
	if err != nil || string(retainedTimestamp) != string(originalTimestamp) {
		t.Fatalf("failed update changed last-good timestamp: got %q, want %q, err=%v", retainedTimestamp, originalTimestamp, err)
	}
	checks := service.HealthChecks()
	if checks["blocklist_test_ip"] != "degraded" || checks["blocklist_firehol_level1"] != "ok" {
		t.Fatalf("health checks after failed source update: %#v (updated around %s)", checks, updated.Format(time.RFC3339))
	}
	restarted := NewBlocklistService(cfg, dir, nil)
	if err := restarted.LoadExisting(); err != nil {
		t.Fatal(err)
	}
	restartedChecks := restarted.HealthChecks()
	if restartedChecks["blocklist_test_ip"] != "ok" || restartedChecks["blocklist_firehol_level1"] != "ok" {
		t.Fatalf("per-source timestamps were not restored after restart: %#v", restartedChecks)
	}
}
