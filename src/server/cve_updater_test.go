package server

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type nvdRoundTripper func(*http.Request) (*http.Response, error)

func (f nvdRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func nvdTestResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestNVDUpdaterFullThenIncrementalMerge(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: nvdRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls++
		query := request.URL.Query()
		if query.Get("resultsPerPage") != "2000" || query.Get("startIndex") != "0" {
			t.Errorf("pagination query = %v", query)
		}
		if calls == 1 {
			if query.Get("lastModStartDate") != "" {
				t.Errorf("first download unexpectedly incremental: %v", query)
			}
			return nvdTestResponse(http.StatusOK, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","descriptions":[]}}]}`), nil
		}
		if query.Get("lastModStartDate") == "" || query.Get("lastModEndDate") == "" {
			t.Errorf("incremental dates missing: %v", query)
		}
		return nvdTestResponse(http.StatusOK, `{"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","descriptions":[{"value":"updated"}]}},{"cve":{"id":"CVE-2026-0002"}}]}`), nil
	})}
	updater := NewNVDUpdater(t.TempDir(), "test-api-key", client)
	updater.Now = func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	updater.Now = func() time.Time { return time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC) }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(updater.DataDir + "/security/cve/nvd.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), `"id"`) != 2 || !strings.Contains(string(data), `"value": "updated"`) {
		t.Fatalf("merged NVD data = %s", data)
	}
	marker, err := os.ReadFile(updater.DataDir + "/security/cve/.last_updated")
	if err != nil || strings.TrimSpace(string(marker)) != "2026-05-02T00:00:00Z" {
		t.Fatalf("marker = %q, err=%v", marker, err)
	}
}

func TestNVDUpdaterWalksBoundedWindowsAndPreservesLastGoodOn429(t *testing.T) {
	var windows [][2]string
	status := http.StatusOK
	client := &http.Client{Transport: nvdRoundTripper(func(request *http.Request) (*http.Response, error) {
		query, _ := url.ParseQuery(request.URL.RawQuery)
		if from, to := query.Get("lastModStartDate"), query.Get("lastModEndDate"); from != "" {
			windows = append(windows, [2]string{from, to})
		}
		if status == http.StatusTooManyRequests {
			return nvdTestResponse(status, "slow down"), nil
		}
		return nvdTestResponse(http.StatusOK, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`), nil
	})}
	updater := NewNVDUpdater(t.TempDir(), "", client)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	updater.Now = func() time.Time { return base }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	base = base.Add(250 * 24 * time.Hour)
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(windows) != 3 {
		t.Fatalf("incremental windows = %d, want 3", len(windows))
	}
	for _, window := range windows {
		start, err := time.Parse("2006-01-02T15:04:05.000", window[0])
		if err != nil {
			t.Fatal(err)
		}
		end, err := time.Parse("2006-01-02T15:04:05.000", window[1])
		if err != nil {
			t.Fatal(err)
		}
		if end.Sub(start) > nvdWindowMax {
			t.Errorf("window length = %s", end.Sub(start))
		}
	}
	dataPath := updater.DataDir + "/security/cve/nvd.json"
	markerPath := updater.DataDir + "/security/cve/.last_updated"
	oldData, _ := os.ReadFile(dataPath)
	oldMarker, _ := os.ReadFile(markerPath)
	status = http.StatusTooManyRequests
	base = base.Add(24 * time.Hour)
	if err := updater.Update(context.Background()); err != ErrNVDRateLimited {
		t.Fatalf("429 error = %v", err)
	}
	newData, _ := os.ReadFile(dataPath)
	newMarker, _ := os.ReadFile(markerPath)
	if string(newData) != string(oldData) || string(newMarker) != string(oldMarker) {
		t.Fatal("rate-limited update changed last-good data")
	}
}

func TestNVDGoneSourcePreservesLastGoodMarksHealthAndWarnsOncePerDay(t *testing.T) {
	status := http.StatusOK
	client := &http.Client{Transport: nvdRoundTripper(func(*http.Request) (*http.Response, error) {
		if status != http.StatusOK {
			return nvdTestResponse(status, "gone"), nil
		}
		return nvdTestResponse(http.StatusOK, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`), nil
	})}
	updater := NewNVDUpdater(t.TempDir(), "", client)
	updater.Endpoint = "https://nvd.example/cves"
	base := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	updater.Now = func() time.Time { return base }
	logger := &sourceWarningLog{}
	updater.SetLogger(logger)
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(updater.DataDir, "security", "cve", "nvd.json")
	markerPath := filepath.Join(updater.DataDir, "security", "cve", ".last_updated")
	oldData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	oldMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}

	status = http.StatusGone
	for range 2 {
		base = base.Add(time.Hour)
		if err := updater.Update(context.Background()); err == nil {
			t.Fatal("gone NVD source update unexpectedly succeeded")
		}
	}
	if got := NVDHealthCheck(updater.DataDir, base); got != "error" {
		t.Fatalf("gone NVD health = %q, want error", got)
	}
	newData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	newMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(newData) != string(oldData) || string(newMarker) != string(oldMarker) {
		t.Fatal("gone NVD source changed last-good data")
	}
	if len(logger.messages) != 1 || logger.messages[0] != "Data source nvd_cve_api is gone: HTTP 410 for https://nvd.example/cves" {
		t.Fatalf("gone NVD warnings = %q", logger.messages)
	}

	status = http.StatusOK
	base = base.Add(time.Hour)
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := NVDHealthCheck(updater.DataDir, base); got != "ok" {
		t.Fatalf("recovered NVD health = %q, want ok", got)
	}
}

func TestNVDHealthCheckFreshnessStates(t *testing.T) {
	dataDir := t.TempDir()
	updatedAt := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	now := updatedAt.Add(24 * time.Hour)
	if got := NVDHealthCheck(dataDir, now); got != "error" {
		t.Fatalf("missing database status = %q, want error", got)
	}
	markerPath := dataDir + "/security/cve/.last_updated"
	if err := os.MkdirAll(dataDir+"/security/cve", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(updatedAt.Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := NVDHealthCheck(dataDir, now); got != "ok" {
		t.Fatalf("fresh database status = %q, want ok", got)
	}
	if got := NVDHealthCheck(dataDir, updatedAt.Add(72*time.Hour+time.Second)); got != "degraded" {
		t.Fatalf("stale database status = %q, want degraded", got)
	}
	if err := os.WriteFile(markerPath, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := NVDHealthCheck(dataDir, now); got != "error" {
		t.Fatalf("invalid database marker status = %q, want error", got)
	}
}
