package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type nvdRoundTripper func(*http.Request) (*http.Response, error)

func (f nvdRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type nvdFeedFixture struct {
	compressed []byte
	feeds      map[string][]byte
	metaHashes map[string]string
	status     int
	failPath   string
	calls      map[string]int
}

func newNVDFeedFixture() *nvdFeedFixture {
	return &nvdFeedFixture{calls: make(map[string]int), feeds: make(map[string][]byte), metaHashes: make(map[string]string)}
}

func (fixture *nvdFeedFixture) set(name, body string) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte(body))
	_ = writer.Close()
	fixture.compressed = compressed.Bytes()
	digest := sha256.Sum256([]byte(body))
	fixture.metaHashes[name] = hex.EncodeToString(digest[:])
}

func (fixture *nvdFeedFixture) transport() nvdRoundTripper {
	return func(request *http.Request) (*http.Response, error) {
		name := filepath.Base(request.URL.Path)
		fixture.calls[name]++
		if fixture.status != 0 && (fixture.failPath == "" || fixture.failPath == name) {
			return &http.Response{StatusCode: fixture.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("failure"))}, nil
		}
		if strings.HasSuffix(name, ".meta") {
			feedName := strings.TrimSuffix(name, ".meta") + ".json.gz"
			body := fixture.feedBytes(feedName)
			if body == nil {
				return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("missing"))}, nil
			}
			hash := fixture.metaHashes[feedName]
			plainSize := 0
			if hash == "" {
				uncompressed, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					return nil, err
				}
				plain, err := io.ReadAll(uncompressed)
				_ = uncompressed.Close()
				if err != nil {
					return nil, err
				}
				digest := sha256.Sum256(plain)
				hash = hex.EncodeToString(digest[:])
				plainSize = len(plain)
			}
			meta := fmt.Sprintf("lastModifiedDate:2026-05-01T00:00:00Z\nsize:%d\ngzSize:%d\nsha256:%s\n", plainSize, len(body), hash)
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(meta))}, nil
		}
		body := fixture.feedBytes(name)
		if body == nil {
			return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("missing"))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
}

func (fixture *nvdFeedFixture) feedBytes(name string) []byte {
	if name == "" {
		return nil
	}
	if body, ok := fixture.feeds[name]; ok {
		return body
	}
	return fixture.compressed
}

func nvdCVE(id, description string) string {
	return fmt.Sprintf(`{"id":%q,"published":"2026-01-01T00:00:00.000","lastModified":"2026-01-02T00:00:00.000","descriptions":[{"value":%q}]}`, id, description)
}

func nvdFeed(cves ...string) string {
	items := make([]string, 0, len(cves))
	for _, cve := range cves {
		items = append(items, `{"cve":`+cve+`}`)
	}
	return `{"format":"NVD_CVE","version":"2.0","vulnerabilities":[` + strings.Join(items, ",") + `]}`
}

func TestNVDUpdaterDownloadsVerifiedFeedsAndAppliesModifiedFeed(t *testing.T) {
	fixture := newNVDFeedFixture()
	fixture.feeds = make(map[string][]byte)
	for year := 2002; year <= 2026; year++ {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, _ = io.WriteString(writer, nvdFeed(nvdCVE(fmt.Sprintf("CVE-%d-0001", year), "initial")))
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		fixture.feeds[fmt.Sprintf("nvdcve-2.0-%d.json.gz", year)] = compressed.Bytes()
	}
	fixture.set("nvdcve-2.0-modified.json.gz", nvdFeed(nvdCVE("CVE-2026-0001", "initial")))
	fixture.feeds["nvdcve-2.0-modified.json.gz"] = fixture.compressed
	client := &http.Client{Transport: fixture.transport()}
	dataDir := t.TempDir()
	updater := NewNVDUpdater(dataDir, "https://nvd.example/feeds/json/cve/2.0", client)
	updater.Now = func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) }
	updater.Wait = func(context.Context, time.Duration) error { return nil }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(dataDir, "security", "cve", "nvd.json")
	initial, err := os.ReadFile(dataPath)
	if err != nil || strings.Count(string(initial), `"id"`) != 25 {
		t.Fatalf("initial NVD record count = %d, err=%v", strings.Count(string(initial), `"id"`), err)
	}
	fixture.set("nvdcve-2.0-modified.json.gz", nvdFeed(nvdCVE("CVE-2026-0001", "updated"), nvdCVE("CVE-2026-0002", "new")))
	fixture.feeds["nvdcve-2.0-modified.json.gz"] = fixture.compressed
	updater.Now = func() time.Time { return time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC) }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(dataPath)
	if err != nil || strings.Count(string(updated), `"id"`) != 26 || !strings.Contains(string(updated), `"value": "updated"`) {
		t.Fatalf("updated NVD data = %s, err=%v", updated, err)
	}
	if fixture.calls["nvdcve-2.0-2026.json.gz"] != 1 || fixture.calls["nvdcve-2.0-modified.json.gz"] != 2 {
		t.Fatalf("year and modified feed downloads = %d and %d", fixture.calls["nvdcve-2.0-2026.json.gz"], fixture.calls["nvdcve-2.0-modified.json.gz"])
	}
	if got := NVDHealthCheck(dataDir, updater.Now()); got != "ok" {
		t.Fatalf("NVD health = %q, want ok", got)
	}
}

func TestNVDUpdaterReusesVerifiedFeedsAfterPartialFirstLoad(t *testing.T) {
	fixture := newNVDFeedFixture()
	fixture.feeds = make(map[string][]byte)
	for year := 2002; year <= 2026; year++ {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, _ = io.WriteString(writer, nvdFeed(nvdCVE(fmt.Sprintf("CVE-%d-0001", year), "initial")))
		_ = writer.Close()
		fixture.feeds[fmt.Sprintf("nvdcve-2.0-%d.json.gz", year)] = compressed.Bytes()
	}
	fixture.set("nvdcve-2.0-modified.json.gz", nvdFeed(nvdCVE("CVE-2026-0002", "modified")))
	fixture.feeds["nvdcve-2.0-modified.json.gz"] = fixture.compressed
	updater := NewNVDUpdater(t.TempDir(), "https://nvd.example/feeds/json/cve/2.0", &http.Client{Transport: fixture.transport()})
	updater.Now = func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) }
	updater.Wait = func(context.Context, time.Duration) error { return nil }
	fixture.status = http.StatusInternalServerError
	fixture.failPath = "nvdcve-2.0-2003.meta"
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("failed first load unexpectedly succeeded")
	}
	firstFeedPath := "nvdcve-2.0-2002.json.gz"
	if fixture.calls[firstFeedPath] != 1 {
		t.Fatalf("first feed download attempts = %d, want 1", fixture.calls[firstFeedPath])
	}
	fixture.status = 0
	fixture.failPath = ""
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fixture.calls[firstFeedPath] != 1 {
		t.Fatalf("verified first feed downloaded again: calls=%d", fixture.calls[firstFeedPath])
	}
	if got := NVDHealthCheck(updater.DataDir, updater.Now()); got != "ok" {
		t.Fatalf("NVD health = %q, want ok", got)
	}
}

func TestNVDUpdaterRedownloadsCorruptCachedFeed(t *testing.T) {
	fixture := newNVDFeedFixture()
	fixture.set("nvdcve-2.0-modified.json.gz", nvdFeed(nvdCVE("CVE-2026-0001", "initial")))
	fixture.feeds = map[string][]byte{"nvdcve-2.0-modified.json.gz": fixture.compressed}
	dataDir := t.TempDir()
	updater := NewNVDUpdater(dataDir, "https://nvd.example/feeds/json/cve/2.0", &http.Client{Transport: fixture.transport()})
	updater.Now = func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) }
	updater.Wait = func(context.Context, time.Duration) error { return nil }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	feedPath := filepath.Join(dataDir, "security", "cve", "feeds", "nvdcve-2.0-modified.json.gz")
	if err := os.WriteFile(feedPath, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fixture.calls["nvdcve-2.0-modified.json.gz"] != 2 {
		t.Fatalf("modified feed downloads = %d, want cached feed re-downloaded once", fixture.calls["nvdcve-2.0-modified.json.gz"])
	}
}

func TestAtomicWriteNVDRollsBackAllStateOnCommitFailure(t *testing.T) {
	dir := t.TempDir()
	paths := []string{
		filepath.Join(dir, "nvd.json"),
		filepath.Join(dir, ".last_updated"),
		filepath.Join(dir, ".modified.sha256"),
	}
	previous := [][]byte{[]byte("old data"), []byte("old marker"), []byte("old hash")}
	for i, path := range paths {
		if err := os.WriteFile(path, previous[i], 0600); err != nil {
			t.Fatal(err)
		}
	}
	failed := false
	rename := func(source, target string) error {
		if target == paths[2] && strings.HasPrefix(filepath.Base(source), ".nvd-update-") && !failed {
			failed = true
			return fmt.Errorf("injected hash commit failure")
		}
		return os.Rename(source, target)
	}
	err := atomicWriteNVDWithRename(dir, paths[0], paths[1], paths[2], []byte("new data"), []byte("new marker"), []byte("new hash"), rename)
	if err == nil {
		t.Fatal("injected NVD commit failure was ignored")
	}
	for i, path := range paths {
		got, readErr := os.ReadFile(path)
		if readErr != nil || !bytes.Equal(got, previous[i]) {
			t.Fatalf("state %q after rollback = %q, err=%v", path, got, readErr)
		}
	}
}

func TestRetryableNVDStatusMatchesSharedRetrySet(t *testing.T) {
	for _, test := range []struct {
		status int
		want   bool
	}{{408, true}, {429, true}, {500, false}, {501, false}, {502, true}, {503, true}, {504, true}, {400, false}} {
		if got := retryableNVDStatus(test.status); got != test.want {
			t.Errorf("retryableNVDStatus(%d) = %t, want %t", test.status, got, test.want)
		}
	}
}

func TestNVDUpdaterChecksumFailureKeepsLastGoodDataAndHealthDegrades(t *testing.T) {
	fixture := newNVDFeedFixture()
	fixture.set("nvdcve-2.0-modified.json.gz", nvdFeed(nvdCVE("CVE-2026-0001", "initial")))
	fixture.feeds = map[string][]byte{"nvdcve-2.0-modified.json.gz": fixture.compressed}
	dataDir := t.TempDir()
	updater := NewNVDUpdater(dataDir, "https://nvd.example/feeds/json/cve/2.0", &http.Client{Transport: fixture.transport()})
	updater.Now = func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) }
	updater.Wait = func(context.Context, time.Duration) error { return nil }
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(dataDir, "security", "cve", "nvd.json")
	oldData, _ := os.ReadFile(dataPath)
	oldMarker, _ := os.ReadFile(filepath.Join(dataDir, "security", "cve", ".last_updated"))
	fixture.set("nvdcve-2.0-modified.json.gz", nvdFeed(nvdCVE("CVE-2026-0002", "new")))
	fixture.feeds["nvdcve-2.0-modified.json.gz"] = []byte("not gzip")
	updater.Now = func() time.Time { return time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC) }
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("checksum failure unexpectedly succeeded")
	}
	newData, _ := os.ReadFile(dataPath)
	newMarker, _ := os.ReadFile(filepath.Join(dataDir, "security", "cve", ".last_updated"))
	if !bytes.Equal(oldData, newData) || !bytes.Equal(oldMarker, newMarker) {
		t.Fatal("failed feed update changed last-good data or freshness marker")
	}
	if got := NVDHealthCheck(dataDir, updater.Now()); got != "degraded" {
		t.Fatalf("NVD health = %q, want degraded", got)
	}
}

func TestNVDUpdaterClassifiesGoneAndConfigurationFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		want   string
	}{{"gone", http.StatusGone, "error"}, {"configuration", http.StatusForbidden, "error"}, {"transient", http.StatusServiceUnavailable, "degraded"}} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newNVDFeedFixture()
			fixture.status = test.status
			dataDir := t.TempDir()
			if test.name == "transient" {
				cveDir := filepath.Join(dataDir, "security", "cve")
				if err := os.MkdirAll(cveDir, 0750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cveDir, "nvd.json"), []byte(`[{"id":"CVE-2026-0001"}]`), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cveDir, ".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			updater := NewNVDUpdater(dataDir, "https://nvd.example/feeds/json/cve/2.0", &http.Client{Transport: fixture.transport()})
			updater.Wait = func(context.Context, time.Duration) error { return nil }
			if err := updater.Update(context.Background()); err == nil {
				t.Fatal("failed feed request unexpectedly succeeded")
			}
			if got := NVDHealthCheck(updater.DataDir, time.Now()); got != test.want {
				t.Fatalf("NVD health = %q, want %q", got, test.want)
			}
		})
	}
}

func TestParseNVDTimestampAcceptsUTCAndOffsets(t *testing.T) {
	for _, value := range []string{"1988-10-01T04:00:00.000", "2026-01-02T03:04:05Z", "2026-01-02T03:04:05+02:00"} {
		if _, err := parseNVDTimestamp(value); err != nil {
			t.Errorf("parseNVDTimestamp(%q): %v", value, err)
		}
	}
	if _, err := parseNVDTimestamp("not a timestamp"); err == nil {
		t.Fatal("invalid NVD timestamp was accepted")
	}
}
